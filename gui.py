#!/usr/bin/env python3
"""DataMasker native desktop column selection and synthetic masking preview."""
from pathlib import Path
import json
import queue
import threading
import tkinter as tk
from tkinter import filedialog,messagebox,ttk

import datamasker as core

BG='#101a25'; PANEL='#1c2936'; BORDER='#354958'; TEXT='#eaf2f8'; MUTED='#a2b3c5'; ACCENT='#60d8bc'; WARN='#f8cb86'; BAD='#ff8d97'
FONT=('Segoe UI',10)


class App:
    def __init__(self,root):
        self.root=root;root.title('DataMasker');root.geometry('1180x760');root.minsize(930,680);root.configure(bg=BG);root.protocol('WM_DELETE_WINDOW',self.close)
        self.filename=tk.StringVar(value='No table selected');self.encoding=tk.StringVar(value='auto');self.delimiter=tk.StringVar(value='auto');self.header=tk.BooleanVar(value=True);self.outdel=tk.StringVar(value='same');self.bom=tk.BooleanVar(value=True);self.escape=tk.BooleanVar(value=True);self.keep_headers=tk.BooleanVar(value=False)
        self.summary=tk.StringVar(value='No inspection yet');self.status=tk.StringVar(value='Select a local CSV or TSV.');self.header_status=tk.StringVar(value='Headers hidden by default.');self.selection_status=tk.StringVar(value='0 columns selected for masking');self.preview_status=tk.StringVar(value='No synthetic preview');self.actions={};self.source=None;self.inspection=None;self.plan=None;self.headers_revealed=False;self.generation=0;self.worker=None;self.cancel=None;self.events=queue.Queue();self.closing=False
        self.theme();self.layout()
        for var in (self.encoding,self.delimiter,self.header):var.trace_add('write',self.input_changed)
        for var in (self.outdel,self.bom,self.escape,self.keep_headers):var.trace_add('write',self.policy_changed)
        root.after(85,self.poll)

    def theme(self):
        s=ttk.Style(self.root);s.theme_use('clam');s.configure('.',font=FONT,background=BG,foreground=TEXT,bordercolor=BORDER)
        s.configure('TFrame',background=BG);s.configure('Panel.TFrame',background=PANEL);s.configure('TLabel',background=BG,foreground=TEXT);s.configure('Title.TLabel',font=('Segoe UI',26,'bold'));s.configure('Sub.TLabel',foreground=MUTED);s.configure('Accent.TLabel',foreground=ACCENT,font=('Segoe UI',10,'bold'))
        s.configure('Card.TLabel',background=PANEL,foreground=TEXT,font=('Segoe UI',13,'bold'));s.configure('Panel.TLabel',background=PANEL,foreground=TEXT);s.configure('Muted.TLabel',background=PANEL,foreground=MUTED,font=('Segoe UI',9));s.configure('Summary.TLabel',background=PANEL,foreground=ACCENT,font=('Segoe UI',12,'bold'))
        s.configure('TCombobox',fieldbackground=BG,background=BORDER,foreground=TEXT,arrowcolor=TEXT,padding=3);s.map('TCombobox',fieldbackground=[('readonly',BG)],foreground=[('readonly',TEXT)])
        s.configure('TCheckbutton',background=PANEL,foreground=TEXT,indicatorcolor=BG);s.map('TCheckbutton',background=[('active',PANEL)],indicatorcolor=[('selected',ACCENT)])
        s.configure('TButton',background=BORDER,foreground=TEXT,borderwidth=0,padding=(11,4));s.map('TButton',background=[('active','#486171'),('disabled',PANEL)],foreground=[('disabled',MUTED)])
        s.configure('Primary.TButton',background=ACCENT,foreground=BG,font=('Segoe UI',10,'bold'));s.map('Primary.TButton',background=[('active','#8becd6'),('disabled',BORDER)],foreground=[('disabled',MUTED)])
        s.configure('Treeview',background=BG,fieldbackground=BG,foreground=TEXT,borderwidth=0,rowheight=26);s.configure('Treeview.Heading',background=BORDER,foreground=TEXT,font=('Segoe UI',9,'bold'),padding=6);s.map('Treeview',background=[('selected','#365f63')],foreground=[('selected',TEXT)])
        s.configure('TNotebook',background=PANEL,borderwidth=0);s.configure('TNotebook.Tab',background=PANEL,foreground=MUTED,padding=(12,4));s.map('TNotebook.Tab',background=[('selected',BORDER)],foreground=[('selected',TEXT)])
        s.configure('Horizontal.TProgressbar',troughcolor=BORDER,background=ACCENT,bordercolor=BORDER)

    def layout(self):
        main=ttk.Frame(self.root,padding=(18,10));main.pack(fill='both',expand=True);main.columnconfigure(0,weight=3);main.columnconfigure(1,weight=4);main.rowconfigure(2,weight=1)
        head=ttk.Frame(main);head.grid(row=0,column=0,columnspan=2,sticky='ew');ttk.Label(head,text='DataMasker',style='Title.TLabel').pack(side='left');ttk.Label(head,text='COLUMN-SCOPED REDACTION   /   '+core.VERSION,style='Accent.TLabel').pack(side='right')
        ttk.Label(main,text='Remove or replace selected columns locally. Preview synthetic examples, never actual row values.',style='Sub.TLabel').grid(row=1,column=0,columnspan=2,sticky='w',pady=(4,16))
        left=ttk.Frame(main,style='Panel.TFrame',padding=10);left.grid(row=2,column=0,sticky='nsew',padx=(0,7));left.columnconfigure(0,weight=1);left.columnconfigure(1,weight=1);left.rowconfigure(8,weight=1)
        ttk.Label(left,text='01   Input and column actions',style='Card.TLabel').grid(row=0,column=0,columnspan=2,sticky='w')
        self.choose=ttk.Button(left,text='Choose CSV / TSV…',style='Primary.TButton',command=self.browse);self.choose.grid(row=1,column=0,columnspan=2,sticky='ew',pady=(10,5));ttk.Label(left,textvariable=self.filename,style='Muted.TLabel',wraplength=300).grid(row=2,column=0,columnspan=2,sticky='w')
        self.label(left,'Encoding',3,0);self.label(left,'Delimiter',3,1)
        ttk.Combobox(left,textvariable=self.encoding,values=core.ENCODINGS,state='readonly',width=10).grid(row=4,column=0,sticky='ew',padx=(0,4));ttk.Combobox(left,textvariable=self.delimiter,values=['auto',*core.DELIMITERS],state='readonly',width=10).grid(row=4,column=1,sticky='ew',padx=(4,0));ttk.Checkbutton(left,text='First record is header',variable=self.header).grid(row=5,column=0,columnspan=2,sticky='w',pady=(8,0))
        self.inspect_button=ttk.Button(left,text='Inspect columns and count rows',style='Primary.TButton',command=self.inspect);self.inspect_button.grid(row=6,column=0,columnspan=2,sticky='ew',pady=(8,7))
        ttk.Label(left,textvariable=self.header_status,style='Muted.TLabel').grid(row=7,column=0,sticky='w');self.reveal_button=ttk.Button(left,text='Reveal headers…',command=self.reveal_headers,state='disabled');self.reveal_button.grid(row=7,column=1,sticky='e')
        table=ttk.Frame(left,style='Panel.TFrame');table.grid(row=8,column=0,columnspan=2,sticky='nsew',pady=(5,6));table.columnconfigure(0,weight=1);table.rowconfigure(0,weight=1)
        self.column_tree=ttk.Treeview(table,columns=('index','header','action'),show='headings',selectmode='extended',height=3)
        for col,title,w in [('index','COL',50),('header','HEADER / GENERIC',175),('action','ACTION',90)]:self.column_tree.heading(col,text=title);self.column_tree.column(col,width=w,minwidth=45)
        self.column_tree.tag_configure('redact',foreground=ACCENT);self.column_tree.tag_configure('drop',foreground=BAD);self.column_tree.tag_configure('row-id',foreground=WARN)
        scroll=ttk.Scrollbar(table,orient='vertical',command=self.column_tree.yview);self.column_tree.configure(yscrollcommand=scroll.set);self.column_tree.grid(row=0,column=0,sticky='nsew');scroll.grid(row=0,column=1,sticky='ns')
        buttons=ttk.Frame(left,style='Panel.TFrame');buttons.grid(row=9,column=0,columnspan=2,sticky='ew');self.action_buttons=[]
        for label,action in [('Redact','redact'),('Drop','drop'),('Row ID','row-id'),('Keep','keep')]:
            b=ttk.Button(buttons,text=label,command=lambda a=action:self.apply_action(a),state='disabled');b.pack(side='left',expand=True,fill='x',padx=(0,3));self.action_buttons.append(b)
        ttk.Label(left,textvariable=self.selection_status,style='Muted.TLabel').grid(row=10,column=0,columnspan=2,sticky='w',pady=(7,5))
        ttk.Label(left,text='Output delimiter (UTF-8)',style='Muted.TLabel').grid(row=11,column=0,sticky='w');ttk.Combobox(left,textvariable=self.outdel,values=['same',*core.DELIMITERS],state='readonly',width=10).grid(row=11,column=1,sticky='ew')
        ttk.Checkbutton(left,text='UTF-8 BOM',variable=self.bom).grid(row=12,column=0,sticky='w');ttk.Checkbutton(left,text='Escape formula-like cells',variable=self.escape).grid(row=12,column=1,sticky='w');ttk.Checkbutton(left,text='Keep selected source header names (private)',variable=self.keep_headers).grid(row=13,column=0,columnspan=2,sticky='w')
        self.preview_button=ttk.Button(left,text='Preview synthetic masking plan',style='Primary.TButton',command=self.preview_mask,state='disabled');self.preview_button.grid(row=14,column=0,columnspan=2,sticky='ew',pady=(8,0));self.cancel_button=ttk.Button(left,text='Cancel operation',command=self.stop,state='disabled');self.cancel_button.grid(row=15,column=0,columnspan=2,sticky='ew',pady=(6,0))

        right=ttk.Frame(main,style='Panel.TFrame',padding=10);right.grid(row=2,column=1,sticky='nsew',padx=(7,0));right.columnconfigure(0,weight=1);right.rowconfigure(3,weight=1)
        ttk.Label(right,text='02   Mask plan and review',style='Card.TLabel').grid(row=0,column=0,sticky='w');ttk.Label(right,textvariable=self.summary,style='Summary.TLabel',wraplength=565).grid(row=1,column=0,sticky='w',pady=(8,6));self.progress=ttk.Progressbar(right,mode='indeterminate');self.progress.grid(row=2,column=0,sticky='ew',pady=(3,8))
        book=ttk.Notebook(right);book.grid(row=3,column=0,sticky='nsew');self.book=book;synthetic=ttk.Frame(book,padding=8);details=ttk.Frame(book,padding=8);book.add(synthetic,text='Synthetic preview');book.add(details,text='Aggregate diagnostics')
        synthetic.columnconfigure(0,weight=1);synthetic.rowconfigure(2,weight=1);ttk.Label(synthetic,text='EXAMPLE DATA  /  not actual source values',style='Accent.TLabel').grid(row=0,column=0,sticky='w',pady=(0,5));ttk.Label(synthetic,textvariable=self.preview_status,style='Sub.TLabel',wraplength=520).grid(row=1,column=0,sticky='w',pady=(0,8))
        frame=ttk.Frame(synthetic);frame.grid(row=2,column=0,sticky='nsew');frame.columnconfigure(0,weight=1);frame.rowconfigure(0,weight=1);self.synthetic_tree=ttk.Treeview(frame,show='headings',height=4)
        hscroll=ttk.Scrollbar(frame,orient='horizontal',command=self.synthetic_tree.xview);vscroll=ttk.Scrollbar(frame,orient='vertical',command=self.synthetic_tree.yview);self.synthetic_tree.configure(xscrollcommand=hscroll.set,yscrollcommand=vscroll.set);self.synthetic_tree.grid(row=0,column=0,sticky='nsew');hscroll.grid(row=1,column=0,sticky='ew');vscroll.grid(row=0,column=1,sticky='ns')
        ttk.Label(synthetic,text='[REDACTED] replaces a selected value. ROW-000001 is the numbered data record, not a hash or stable person identifier. Untouched output columns can still contain private information.',style='Sub.TLabel',wraplength=520).grid(row=3,column=0,sticky='w',pady=(5,0))
        details.columnconfigure(0,weight=1);details.rowconfigure(0,weight=1);self.details=self.text_box(details);self.set_text(self.details,'Inspect a local table to see row counts and shape evidence. No actual row values are shown.')
        ttk.Label(right,text='Masking selected columns does not guarantee anonymization. Review untouched columns and export only to a trusted destination.',style='Muted.TLabel',wraplength=550).grid(row=4,column=0,sticky='w',pady=(8,6))
        self.export_button=ttk.Button(right,text='Export masked copy to new file…',style='Primary.TButton',command=self.export,state='disabled');self.export_button.grid(row=5,column=0,sticky='ew');self.report_button=ttk.Button(right,text='Save aggregate report…',command=self.save_report,state='disabled');self.report_button.grid(row=6,column=0,sticky='ew',pady=(6,0));ttk.Label(main,textvariable=self.status,style='Accent.TLabel',wraplength=900).grid(row=3,column=0,columnspan=2,sticky='w',pady=(6,0))

    def label(self,parent,text,row,col):ttk.Label(parent,text=text,style='Muted.TLabel').grid(row=row,column=col,sticky='w',padx=(4,0) if col==1 else (0,0),pady=(9,3))
    def text_box(self,parent):
        frame=ttk.Frame(parent);frame.grid(row=0,column=0,sticky='nsew');frame.columnconfigure(0,weight=1);frame.rowconfigure(0,weight=1);text=tk.Text(frame,bg=BG,fg=TEXT,relief='flat',wrap='word',padx=9,pady=8,font=FONT,width=45,height=8,state='disabled');scroll=ttk.Scrollbar(frame,orient='vertical',command=text.yview);text.configure(yscrollcommand=scroll.set);text.grid(row=0,column=0,sticky='nsew');scroll.grid(row=0,column=1,sticky='ns');return text
    @staticmethod
    def set_text(widget,text):widget.configure(state='normal');widget.delete('1.0','end');widget.insert('1.0',text);widget.configure(state='disabled')
    def input_changed(self,*_):self.generation+=1;self.clear_inspection();self.status.set('Input format changed. Inspect again.')
    def policy_changed(self,*_):self.generation+=1;self.clear_plan();self.status.set('Mask settings changed. Generate a fresh preview.')
    def clear_plan(self):self.plan=None;self.synthetic_tree.delete(*self.synthetic_tree.get_children());self.synthetic_tree.configure(columns=());self.preview_status.set('No current synthetic preview');self.export_button.configure(state='disabled')
    def clear_inspection(self):
        self.inspection=None;self.actions={};self.headers_revealed=False;self.column_tree.delete(*self.column_tree.get_children());self.header_status.set('Headers hidden by default.');self.reveal_button.configure(text='Reveal headers…');self.summary.set('No current inspection');self.selection_status.set('0 columns selected for masking');self.clear_plan()
        for b in (self.reveal_button,self.preview_button,self.report_button,*self.action_buttons):b.configure(state='disabled')
    def browse(self):
        if self.worker and self.worker.is_alive():return
        path=filedialog.askopenfilename(parent=self.root,title='Select table',filetypes=[('CSV/TSV','*.csv *.tsv *.txt'),('All files','*')]);
        if path:self.source=Path(path);self.filename.set(self.source.name);self.generation+=1;self.clear_inspection();self.status.set('Source selected. Inspect first.')
    def busy(self,worker):
        self.cancel=threading.Event();self.progress.start(14)
        for b in (self.choose,self.inspect_button,self.preview_button,self.export_button,self.report_button,self.reveal_button,*self.action_buttons):b.configure(state='disabled')
        self.cancel_button.configure(state='normal');self.worker=threading.Thread(target=worker,daemon=False);self.worker.start()
    def input_options(self):return core.InputOptions(self.encoding.get(),self.delimiter.get(),self.header.get())
    def policy(self):return core.Policy(tuple(sorted(self.actions.items())),self.outdel.get(),self.bom.get(),self.escape.get(),self.keep_headers.get())
    def inspect(self):
        if self.worker and self.worker.is_alive():return
        if self.source is None:messagebox.showinfo('Select source','Choose a CSV or TSV file first.',parent=self.root);return
        source=self.source;options=self.input_options();generation=self.generation;self.clear_inspection();self.status.set('Counting records and inspecting structure locally…')
        def work():
            try:r=core.scan(source,options,cancel=self.cancel,progress=lambda n:self.events.put(('progress',n)));self.events.put(('inspect',(generation,r)))
            except core.Cancelled:self.events.put(('cancelled',None))
            except (core.MaskError,ValueError,OSError) as exc:self.events.put(('error',str(exc)))
        self.busy(work)
    def poll(self):
        try:
            while True:
                kind,data=self.events.get_nowait()
                if kind=='progress':self.status.set(f'Processing locally · {data:,} records');continue
                self.progress.stop();self.cancel_button.configure(state='disabled');self.choose.configure(state='normal');self.inspect_button.configure(state='normal')
                if kind=='inspect':
                    generation,result=data
                    if generation==self.generation:self.inspection=result;self.render_inspection();self.status.set('Inspection complete. Select columns by position.')
                    else:self.status.set('Input settings changed; inspect again.')
                elif kind=='plan':
                    generation,result=data
                    if generation==self.generation:self.plan=result;self.render_plan();self.status.set('Synthetic preview ready. No real row values shown.')
                    else:self.status.set('Mask settings changed; preview again.')
                elif kind=='export':self.status.set(f"New masked file saved: {data['data_rows']:,} data rows · {data['output_bytes']:,} bytes.")
                elif kind=='cancelled':self.status.set('Cancelled. No completed output.')
                else:self.status.set('Operation failed.');self.set_text(self.details,data);self.book.select(1)
                self.restore_controls()
        except queue.Empty:pass
        if self.closing and not (self.worker and self.worker.is_alive()):self.root.destroy();return
        self.root.after(85,self.poll)
    def restore_controls(self):
        if self.inspection:
            for b in self.action_buttons:b.configure(state='normal')
            self.report_button.configure(state='normal');self.reveal_button.configure(state='normal' if self.inspection.headers is not None else 'disabled')
            self.preview_button.configure(state='normal' if self.actions else 'disabled')
        if self.plan and self.plan.report['plan_ready']:self.export_button.configure(state='normal')
    def render_inspection(self):
        r=self.inspection.report;self.summary.set(f"{r['data_rows']:,} data rows · {r['source_columns']} columns · {r['ragged_rows']:,} ragged · {r['input_delimiter']} delimiter")
        self.render_columns();self.render_details(r);self.book.select(1)
    def render_columns(self):
        if not self.inspection:return
        selected=self.column_tree.selection();self.column_tree.delete(*self.column_tree.get_children());headers=self.inspection.headers
        for i in range(1,self.inspection.report['source_columns']+1):
            label=json.dumps(headers[i-1][:100],ensure_ascii=True)+('…' if len(headers[i-1])>100 else '') if self.headers_revealed and headers is not None else f'Column {i}'
            action=self.actions.get(i,'keep');self.column_tree.insert('','end',iid=str(i),values=(i,label,action.upper()),tags=(action,))
        for key in selected:
            if self.column_tree.exists(key):self.column_tree.selection_add(key)
    def reveal_headers(self):
        if not self.inspection or self.inspection.headers is None:return
        if self.headers_revealed:self.headers_revealed=False
        elif messagebox.askyesno('Reveal source headers?','Header names may contain personal data. Show them on this screen only? Reports remain redacted.',parent=self.root):self.headers_revealed=True
        self.header_status.set('Source headers shown locally.' if self.headers_revealed else 'Headers hidden by default.');self.reveal_button.configure(text='Hide headers' if self.headers_revealed else 'Reveal headers…');self.render_columns()
    def apply_action(self,action):
        if not self.inspection or self.worker and self.worker.is_alive():return
        selected=self.column_tree.selection()
        if not selected:return
        for key in selected:
            i=int(key)
            if action=='keep':self.actions.pop(i,None)
            else:self.actions[i]=action
        self.generation+=1;self.clear_plan();self.selection_status.set(f'{len(self.actions)} columns selected for masking');self.render_columns();self.restore_controls()
    def preview_mask(self):
        if not self.inspection or not self.actions or self.worker and self.worker.is_alive():return
        source=self.source;options=self.input_options();policy=self.policy();signature=self.inspection.signature;generation=self.generation
        try:core.validate_policy(policy,self.inspection.report['source_columns'])
        except core.MaskError as exc:messagebox.showwarning('Check column actions',str(exc),parent=self.root);return
        self.clear_plan();self.status.set('Checking masked output and generating synthetic examples…')
        def work():
            try:
                if core.source_signature(source)!=signature:raise core.MaskError('Source changed; inspect columns again.')
                r=core.scan(source,options,policy,cancel=self.cancel,progress=lambda n:self.events.put(('progress',n)))
                if r.signature!=signature:raise core.MaskError('Source changed; inspect columns again.')
                self.events.put(('plan',(generation,r)))
            except core.Cancelled:self.events.put(('cancelled',None))
            except (core.MaskError,ValueError,OSError) as exc:self.events.put(('error',str(exc)))
        self.busy(work)
    def render_details(self,r):
        lines=[f"Encoding: {r['input_encoding']} · delimiter: {r['input_delimiter']}",f"Records: {r['records']:,} · data rows: {r['data_rows']:,} · source columns: {r['source_columns']}",f"Ragged rows: {r['ragged_rows']:,} · formula-like source cells: {r['formula_like_source_cells']:,}"]
        if 'actions' in r:lines.extend([f"Output columns: {r['output_columns']} · exact bytes: {r['output_bytes'] if r['output_bytes'] is not None else 'unavailable'}",f"Redacted cells: {r['redacted_data_cells']} · dropped cells: {r['dropped_data_cells']} · row IDs: {r['row_id_data_cells']}",f"Formula-like output cells: {r['formula_like_output_cells']} · escaped: {r['formula_cells_escaped']} · policy {r['formula_policy']}",f"Plan ready: {r['plan_ready']}"])
        for item in r['ragged_issues'][:20]:lines.append(f"Record {item['record']} (line {item['physical_line_end']}): {item['actual']} fields, expected {item['expected']}")
        lines.extend(['','Notes:']+r['notes']);self.set_text(self.details,'\n'.join(lines))
    def render_plan(self):
        r=self.plan.report;s=r['synthetic_preview'];cols=[str(i) for i in range(len(s['columns']))];self.synthetic_tree.configure(columns=cols);self.synthetic_tree.delete(*self.synthetic_tree.get_children())
        for i,label in enumerate(s['columns']):self.synthetic_tree.heading(str(i),text=label.upper());self.synthetic_tree.column(str(i),width=145,minwidth=100)
        for row in s['rows']:self.synthetic_tree.insert('','end',values=row)
        self.preview_status.set(f"{r['output_columns']} output columns · {r['data_rows']:,} real data rows · {s['truncated_columns']} extra columns not shown"+(' · EXPORT BLOCKED' if not r['plan_ready'] else ''))
        self.render_details(r);self.book.select(0)
    def export(self):
        if not self.plan or not self.plan.report['plan_ready'] or self.worker and self.worker.is_alive():return
        if self.plan.input_options.delimiter=='auto' and not messagebox.askyesno('Confirm source delimiter',f"Auto-detected {self.plan.report['input_delimiter']} delimiter. Confirm it matches the actual source columns. If unsure, choose the delimiter explicitly and inspect again.",parent=self.root):return
        if not messagebox.askyesno('Export selected masking plan?','Only selected columns are masked. Untouched values, header names and row order may still identify people. Create a new local file with this plan?',parent=self.root):return
        if self.plan.policy.escape_formulas and self.plan.report['formula_cells_escaped'] and not messagebox.askyesno('Escape formula-like values?','The selected policy prefixes apostrophes to flagged output cells, including some ordinary negative numbers. Continue with these changes?',parent=self.root):return
        if not self.plan.policy.escape_formulas and self.plan.report['formula_like_output_cells'] and not messagebox.askyesno('Preserve formula-like cells?','Formula-like values are preserved as selected. They may be interpreted by spreadsheet software. Continue?',parent=self.root):return
        ext='.tsv' if self.plan.report['output_delimiter']=='tab' else '.csv';path=filedialog.asksaveasfilename(parent=self.root,title='Choose new masked file',defaultextension=ext,initialfile=self.source.stem+'-masked'+ext,filetypes=[('Table','*.csv *.tsv'),('All files','*')]);
        if not path:return
        source=self.source;plan=self.plan;self.status.set('Rechecking plan and streaming a new masked file…')
        def work():
            try:r=core.export(source,Path(path),plan.input_options,plan.policy,plan,self.cancel,lambda n:self.events.put(('progress',n)));self.events.put(('export',r))
            except core.Cancelled:self.events.put(('cancelled',None))
            except (core.MaskError,ValueError,OSError) as exc:self.events.put(('error',str(exc)))
        self.busy(work)
    def save_report(self):
        if not self.inspection:return
        report=self.plan.report if self.plan else self.inspection.report;path=filedialog.asksaveasfilename(parent=self.root,defaultextension='.json',initialfile='datamasker-report.json',filetypes=[('JSON report','*.json')]);
        if path:
            try:
                with Path(path).open('x',encoding='utf-8') as f:json.dump(report,f,ensure_ascii=True,indent=2);f.write('\n')
                self.status.set('Aggregate report saved without source values.')
            except OSError as exc:messagebox.showerror('Could not save report',str(exc),parent=self.root)
    def stop(self):
        if self.cancel:self.cancel.set();self.cancel_button.configure(state='disabled');self.status.set('Cancelling local operation…')
    def close(self):
        if self.worker and self.worker.is_alive():self.closing=True;self.stop()
        else:self.root.destroy()


def main():
    root=tk.Tk();App(root);root.mainloop()

if __name__=='__main__':main()
