#!/usr/bin/env python3
"""Local, column-scoped CSV/TSV masking with synthetic previews and new-file export."""
from __future__ import annotations

import argparse
import codecs
from collections import Counter
import csv
from dataclasses import dataclass
import hashlib
import io
import itertools
import json
from pathlib import Path
import os
import stat
import sys
import tempfile
import threading
import unicodedata

VERSION='0.1.0'
ENCODINGS=('auto','utf-8','utf-8-sig','utf-16','utf-16-le','utf-16-be','utf-32','cp1251','cp1252','latin-1')
DELIMITERS={'comma':',','tab':'\t','semicolon':';','pipe':'|'}
MAX_INPUT=128*1024*1024
MAX_OUTPUT=512*1024*1024
MAX_FIELD=1024*1024
MAX_RECORD=16*1024*1024
MAX_COLUMNS=1024
MAX_ROWS=200_000
REDACTED='[REDACTED]'
ACTIONS=('redact','drop','row-id')

class MaskError(Exception):pass
class Cancelled(Exception):pass

@dataclass(frozen=True)
class InputOptions:
    encoding:str='auto'
    delimiter:str='auto'
    header:bool=True
    max_rows:int=MAX_ROWS

@dataclass(frozen=True)
class Policy:
    actions:tuple[tuple[int,str],...]=()
    output_delimiter:str='same'
    bom:bool=True
    escape_formulas:bool=True
    keep_selected_headers:bool=False

@dataclass
class Result:
    report:dict
    signature:tuple
    headers:tuple[str,...]|None  # local explicit reveal only, never included in the report
    input_options:InputOptions
    policy:Policy|None
    digest:str|None  # exact output preview check, never derived from a single private value or published


def check_cancel(cancel):
    if cancel is not None and cancel.is_set():raise Cancelled('Operation cancelled')

def source_signature(path):
    attrs=path.stat()
    if not stat.S_ISREG(attrs.st_mode) or attrs.st_size>MAX_INPUT:raise MaskError('Choose a regular local table up to 128 MiB.')
    return (attrs.st_dev,attrs.st_ino,attrs.st_size,attrs.st_mtime_ns,attrs.st_ctime_ns)

def validate_input(options):
    if options.encoding not in ENCODINGS or options.delimiter not in ('auto',*DELIMITERS):raise MaskError('Unsupported input encoding or delimiter.')
    if not 1<=options.max_rows<=1_000_000:raise MaskError('Record limit must be 1–1,000,000.')


def detect_format(path,options):
    with path.open('rb') as f:raw=f.read(65536)
    bom=None
    for mark,enc in ((codecs.BOM_UTF32_LE,'utf-32'),(codecs.BOM_UTF32_BE,'utf-32'),(codecs.BOM_UTF8,'utf-8-sig'),(codecs.BOM_UTF16_LE,'utf-16'),(codecs.BOM_UTF16_BE,'utf-16')):
        if raw.startswith(mark):bom=enc;break
    encoding=(bom or 'utf-8') if options.encoding=='auto' else options.encoding
    if options.encoding=='auto' and not bom and b'\x00' in raw:raise MaskError('BOM-less NUL bytes in sample; choose known encoding explicitly.')
    try:sample=codecs.getincrementaldecoder(encoding)(errors='strict').decode(raw,final=len(raw)<65536)
    except UnicodeError as exc:raise MaskError('Could not decode sample. Choose the known encoding; legacy encodings are not guessed.') from exc
    delimiter=options.delimiter;notes=[]
    if delimiter=='auto':
        scores=[]
        for name,char in DELIMITERS.items():
            widths=[]
            try:
                for i,row in enumerate(csv.reader(io.StringIO(sample,newline=''),delimiter=char,strict=False)):
                    if i>=40:break
                    if row:widths.append(len(row))
            except csv.Error:pass
            multi=[(n,width) for width,n in Counter(widths).items() if width>1]
            if multi:
                support,width=max(multi);scores.append((support,support/max(1,len(widths)),name))
        scores.sort(reverse=True)
        # Competing delimiters can parse different numbers of logical records,
        # especially with multiline quoted fields. A larger support count is
        # not evidence that the delimiter is correct when both shapes agree.
        plausible=[name for support,ratio,name in scores if support>=1 and ratio>=0.9]
        if len(plausible)>1:
            raise MaskError('Multiple plausible delimiters in sample. Select the known source delimiter explicitly and preview again.')
        if not scores:delimiter='tab' if path.suffix.casefold()=='.tsv' else 'comma';notes.append('No multi-column separator identified in sample; extension convention used.')
        elif len(scores)>1 and scores[0][:2]==scores[1][:2]:raise MaskError('Ambiguous delimiter sample. Select the known delimiter explicitly.')
        else:
            delimiter=scores[0][2]
            if scores[0][0]<2:notes.append('Only one multi-column sample record; confirm delimiter if uncertain.')
    if options.delimiter=='auto':notes.append(f'Auto delimiter suggestion: {delimiter}. Verify it matches the intended source columns before masking.')
    return encoding,delimiter,notes


def formula_risky(value):
    i=0
    while i<len(value) and (value[i].isspace() or unicodedata.category(value[i]) in ('Cf','Cc')):
        if value[i] in '\t\r\n':return True
        i+=1
    return i<len(value) and value[i] in '=+-@＝＋－＠'


def validate_policy(policy,width):
    if not policy.actions:raise MaskError('Select at least one column to redact, drop or replace with row IDs.')
    if policy.output_delimiter not in ('same',*DELIMITERS):raise MaskError('Unsupported output delimiter.')
    mapping={}
    for index,action in policy.actions:
        if not isinstance(index,int) or not 1<=index<=width:raise MaskError('Column index outside source width.')
        if action not in ACTIONS:raise MaskError('Unknown masking action.')
        if index in mapping:raise MaskError('A column has multiple masking actions.')
        mapping[index]=action
    if sum(action=='drop' for action in mapping.values())==width:raise MaskError('At least one output column must remain.')
    return mapping


def transform(row,mapping,data_index,header,policy):
    result=[]
    for index,value in enumerate(row,1):
        action=mapping.get(index,'keep')
        if action=='drop':continue
        if header:
            if action!='keep' and not policy.keep_selected_headers:value=f'COLUMN_{index}_{"REDACTED" if action=="redact" else "ROW_ID"}'
        elif action=='redact':value=REDACTED
        elif action=='row-id':value=f'ROW-{data_index:06d}'
        result.append(value)
    flags=sum(formula_risky(value) for value in result)
    if policy.escape_formulas:result=["'"+value if formula_risky(value) else value for value in result]
    return result,flags


def serialize(row,delimiter):
    text=io.StringIO(newline='');csv.writer(text,delimiter=delimiter,quoting=csv.QUOTE_ALL,lineterminator='\r\n').writerow(row);data=text.getvalue().encode('utf-8')
    if len(data)>MAX_RECORD:raise MaskError('Encoded logical record exceeds 16 MiB.')
    return data


def synthetic(width,mapping):
    # Never use actual source header or cell values here.
    output_columns=[i for i in range(1,width+1) if mapping.get(i)!='drop']
    headings=[f'Column {i} ({mapping.get(i,"keep")})' for i in output_columns[:20]]
    rows=[]
    for r in range(1,4):
        values=[]
        for i in output_columns[:20]:
            action=mapping.get(i,'keep')
            values.append(REDACTED if action=='redact' else f'ROW-{r:06d}' if action=='row-id' else f'SAMPLE_C{i}_R{r}')
        rows.append(values)
    return {'label':'Synthetic example only — not actual source rows or headers.','columns':headings,'rows':rows,'truncated_columns':max(0,len(output_columns)-20)}


def scan(path:Path,options:InputOptions,policy:Policy|None=None,stream=None,cancel=None,progress=None)->Result:
    validate_input(options);check_cancel(cancel);initial=source_signature(path);csv.field_size_limit(MAX_FIELD);encoding,delimiter,notes=detect_format(path,options)
    records=0;data_rows=0;width=0;ragged=0;ragged_sample=[];source_formula=0;output_formula=0;output_escaped=0;bytes_out=0;redacted=0;dropped=0;ids=0;headers=None;mapping={};output_delimiter=None;digest=hashlib.sha256() if policy else None;output_header_duplicates=0
    if stream is not None and policy is None:raise MaskError('An explicit policy is required for export.')
    def add(data):
        nonlocal bytes_out
        bytes_out+=len(data)
        if bytes_out>MAX_OUTPUT:raise MaskError('Projected output exceeds 512 MiB.')
        digest.update(data)
        if stream is not None:stream.write(data)
    try:
        with path.open('r',encoding=encoding,newline='',errors='strict') as f:
            reader=csv.reader(f,delimiter=DELIMITERS[delimiter],strict=True);first=next(reader,None)
            if first is None:raise MaskError('Input contains no logical records.')
            width=len(first)
            if width==0 or width>MAX_COLUMNS:raise MaskError('First record must have 1–1,024 fields.')
            if policy:
                mapping=validate_policy(policy,width);output_delimiter=delimiter if policy.output_delimiter=='same' else policy.output_delimiter
                if policy.bom:add(codecs.BOM_UTF8)
            if options.header:
                records=1;headers=tuple(first);source_formula+=sum(formula_risky(value) for value in first)
                if policy:
                    out,flags=transform(first,mapping,0,True,policy);output_formula+=flags;output_escaped+=flags if policy.escape_formulas else 0;output_header_duplicates=len(out)-len(set(out));add(serialize(out,DELIMITERS[output_delimiter]))
                rows=reader
            else:rows=itertools.chain([first],reader)
            for row in rows:
                check_cancel(cancel);records+=1
                if records>options.max_rows:raise MaskError('Record limit reached; no complete plan/export.')
                if len(row)>MAX_COLUMNS:raise MaskError('A record exceeds 1,024 fields.')
                data_rows+=1;source_formula+=sum(formula_risky(value) for value in row)
                if progress and records%1000==1:progress(records)
                if len(row)!=width:
                    ragged+=1
                    if len(ragged_sample)<100:ragged_sample.append({'record':records,'physical_line_end':reader.line_num,'expected':width,'actual':len(row)})
                    # Ambiguous alignment must not be masked or exported; continue counting only in preview.
                    if stream is not None:raise MaskError('Uneven record lengths detected; export refused to prevent column misalignment.')
                    continue
                if policy:
                    out,flags=transform(row,mapping,data_rows,False,policy);output_formula+=flags;output_escaped+=flags if policy.escape_formulas else 0
                    redacted+=sum(a=='redact' for a in mapping.values());dropped+=sum(a=='drop' for a in mapping.values());ids+=sum(a=='row-id' for a in mapping.values())
                    add(serialize(out,DELIMITERS[output_delimiter]))
    except UnicodeError as exc:raise MaskError('Input could not be decoded using selected encoding; no output published.') from exc
    except csv.Error as exc:raise MaskError('CSV quoting or field-size error; no output published.') from exc
    if source_signature(path)!=initial:raise MaskError('Source file changed during scanning; retry.')
    if ragged:notes.append('Uneven data record lengths detected. Export is blocked; selected columns cannot be applied reliably.')
    if policy:
        notes.append('Only selected columns are masked. Untouched values, headers, row count and row order can still identify people. This is not guaranteed anonymization.')
        if ids:notes.append('Row IDs are sequential by data-row order, not value hashes or stable person identifiers.')
        if output_formula:notes.append('Formula-like output cells '+('will be prefixed with an apostrophe. This changes those cells.' if policy.escape_formulas else 'will be preserved. Treat untrusted spreadsheet data cautiously.'))
        if output_header_duplicates:notes.append('Output has repeated header names; column positions remain deterministic.')
        if policy.keep_selected_headers:notes.append('Selected source header names explicitly preserved; they may contain private data.')
    report={'version':VERSION,'source_bytes':initial[2],'input_encoding':encoding,'input_delimiter':delimiter,'header':options.header,'records':records,'data_rows':data_rows,'source_columns':width,'ragged_rows':ragged,'ragged_issues':ragged_sample,'ragged_issues_truncated':ragged>len(ragged_sample),
            'formula_like_source_cells':source_formula,'plan_ready':policy is not None and ragged==0,'notes':notes,
            'privacy':'Aggregate diagnostics and synthetic examples only; no source headers, row values, paths or private fingerprints.'}
    if policy:report.update({'actions':[{'column':i,'action':a} for i,a in sorted(mapping.items())],'output_columns':width-sum(a=='drop' for a in mapping.values()),'output_delimiter':output_delimiter,'output_encoding':'utf-8-sig' if policy.bom else 'utf-8',
        'output_bytes':bytes_out if not ragged else None,'redacted_data_cells':redacted if not ragged else None,'dropped_data_cells':dropped if not ragged else None,'row_id_data_cells':ids if not ragged else None,
        'formula_like_output_cells':output_formula if not ragged else None,'formula_cells_escaped':output_escaped if not ragged else None,'formula_policy':'escape' if policy.escape_formulas else 'preserve','keep_selected_headers':policy.keep_selected_headers,
        'duplicate_output_headers':output_header_duplicates,'synthetic_preview':synthetic(width,mapping)})
    return Result(report,initial,headers,options,policy,digest.hexdigest() if digest and not ragged else None)


def verify(path,length,digest,cancel):
    if path.stat().st_size!=length:raise MaskError('Output length differs from verified preview.')
    h=hashlib.sha256()
    with path.open('rb') as f:
        while True:
            check_cancel(cancel);chunk=f.read(1024*1024)
            if not chunk:break
            h.update(chunk)
    if h.hexdigest()!=digest:raise MaskError('Output bytes differ from verified preview.')


def export(path:Path,dest:Path,options:InputOptions,policy:Policy,expected:Result|None=None,cancel=None,progress=None)->dict:
    validate_input(options);check_cancel(cancel)
    if path.resolve()==dest.resolve() or dest.exists() or dest.is_symlink():raise MaskError('Output must be a new file, not the original or existing path.')
    expected=expected or scan(path,options,policy,cancel=cancel,progress=progress)
    if not expected.report['plan_ready'] or expected.digest is None:raise MaskError('Mask plan is blocked; fix uneven record lengths before exporting.')
    if expected.signature!=source_signature(path) or expected.input_options!=options or expected.policy!=policy:raise MaskError('Source or masking settings changed since preview; generate new preview.')
    stage=None;owned=None;completed=False
    try:
        with tempfile.NamedTemporaryFile(mode='wb',dir=dest.parent,prefix='.datamasker-',suffix='.tmp',delete=False) as f:
            stage=Path(f.name);actual=scan(path,options,policy,f,cancel,progress);f.flush();os.fsync(f.fileno())
        if actual.signature!=expected.signature or actual.report!=expected.report or actual.digest!=expected.digest:raise MaskError('Encoded result differs from preview; no output published.')
        verify(stage,actual.report['output_bytes'],actual.digest,cancel);check_cancel(cancel)
        try:
            attrs=stage.lstat();identity=(attrs.st_dev,attrs.st_ino);os.link(stage,dest);owned=identity
        except FileExistsError:raise MaskError('Output appeared during export; not overwritten.')
        except OSError:
            with stage.open('rb') as src,dest.open('xb') as out:
                attrs=os.fstat(out.fileno());owned=(attrs.st_dev,attrs.st_ino)
                while True:
                    check_cancel(cancel);chunk=src.read(1024*1024)
                    if not chunk:break
                    out.write(chunk)
                out.flush();os.fsync(out.fileno())
        verify(dest,actual.report['output_bytes'],actual.digest,cancel);completed=True;return actual.report
    finally:
        cleanup_failed=False
        if stage is not None:
            try:stage.unlink()
            except OSError:cleanup_failed=True
        if owned is not None and not completed:
            try:
                attrs=dest.lstat()
                if attrs.st_ino and (attrs.st_dev,attrs.st_ino)==owned:dest.unlink()
                else:cleanup_failed=True
            except FileNotFoundError:pass
            except OSError:cleanup_failed=True
        if cleanup_failed:raise MaskError('Export cleanup could not be verified; inspect the destination for own partial/staging file. Foreign data was not removed.')


def parse_actions(args)->tuple[tuple[int,str],...]:
    result=[]
    for attr,action in [('redact','redact'),('drop','drop'),('row_id','row-id')]:
        for group in getattr(args,attr,[]) or []:
            for item in group.split(','):
                try:index=int(item.strip())
                except ValueError as exc:raise MaskError('Column selections must be comma-separated 1-based integers.') from exc
                result.append((index,action))
    return tuple(sorted(result))


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--version',action='version',version=VERSION);sub=p.add_subparsers(dest='operation',required=True)
    def common(parser):
        parser.add_argument('--file',required=True,type=Path);parser.add_argument('--encoding',choices=ENCODINGS,default='auto');parser.add_argument('--delimiter',choices=['auto',*DELIMITERS],default='auto');parser.add_argument('--no-header',action='store_true');parser.add_argument('--max-rows',type=int,default=MAX_ROWS)
    def actions(parser):
        for flag in ('redact','drop','row-id'):parser.add_argument('--'+flag,action='append',default=[],metavar='N[,N...]')
        parser.add_argument('--out-delimiter',choices=['same',*DELIMITERS],default='same');parser.add_argument('--no-bom',action='store_true');parser.add_argument('--preserve-formulas',action='store_true');parser.add_argument('--keep-selected-headers',action='store_true')
    a=sub.add_parser('inspect');common(a);a.add_argument('--reveal-headers',action='store_true',help='Explicitly show source header values; may contain personal data')
    b=sub.add_parser('preview');common(b);actions(b);c=sub.add_parser('export');common(c);actions(c);c.add_argument('--output',type=Path,required=True)
    args=p.parse_args(argv)
    try:
        options=InputOptions(args.encoding,args.delimiter,not args.no_header,args.max_rows)
        if args.operation=='inspect':
            result=scan(args.file,options);report=dict(result.report)
            if args.reveal_headers:print('Warning: explicitly requested source header values may contain personal data.',file=sys.stderr);report['explicit_headers']=result.headers
            print(json.dumps(report,ensure_ascii=True,indent=2));return 1 if report['ragged_rows'] else 0
        policy=Policy(parse_actions(args),args.out_delimiter,not args.no_bom,not args.preserve_formulas,args.keep_selected_headers)
        if args.operation=='preview':report=scan(args.file,options,policy).report
        else:report=export(args.file,args.output,options,policy)
        if policy.keep_selected_headers:print('Warning: selected header names were preserved by explicit request.',file=sys.stderr)
        if not policy.escape_formulas and report.get('formula_like_output_cells'):print('Warning: formula-like output cells preserved.',file=sys.stderr)
        print(json.dumps(report,ensure_ascii=True,indent=2));return 0 if report['plan_ready'] else 1
    except (MaskError,ValueError,OSError) as exc:print('DataMasker: '+str(exc),file=sys.stderr);return 2
    except KeyboardInterrupt:return 130

if __name__=='__main__':raise SystemExit(main())
