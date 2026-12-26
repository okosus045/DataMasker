import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import datamasker as dm


class MaskTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.src=self.root/'source.csv';self.dest=self.root/'masked.csv';self.script=Path(dm.__file__).resolve();self.options=dm.InputOptions(delimiter='comma')
    def tearDown(self):self.tmp.cleanup()
    def rows(self,rows,encoding='utf-8',delimiter=','):
        with self.src.open('w',encoding=encoding,newline='') as f:csv.writer(f,delimiter=delimiter).writerows(rows)
        return self.src
    def read(self,delimiter=','):
        with self.dest.open(encoding='utf-8-sig',newline='') as f:return list(csv.reader(f,delimiter=delimiter))
    def scan(self,policy=None,**kw):return dm.scan(self.src,self.options,policy,**kw)
    def export(self,policy,**kw):return dm.export(self.src,self.dest,self.options,policy,**kw)
    def cli(self,mode,*args):return subprocess.run([sys.executable,str(self.script),mode,'--file',str(self.src),'--delimiter','comma',*map(str,args)],capture_output=True,text=True,timeout=20)
    def test_inspection_no_private_values(self):
        self.rows([['private-header','other'],['private-value','test']]);r=self.scan();self.assertEqual(r.report['data_rows'],1);self.assertEqual(r.report['source_columns'],2);self.assertEqual(r.headers[0],'private-header');text=json.dumps(r.report);self.assertNotIn('private-header',text);self.assertNotIn('private-value',text);self.assertNotIn(str(self.src),text)
    def test_combined_redact_drop_row_id_and_source_unchanged(self):
        self.rows([['private-name','private-email','private-id','public'],['secret Alice','alice-demo@test','secret-id-A','ok'],['secret Bob','bob-demo@test','secret-id-B','yes']]);before=self.src.read_bytes();p=dm.Policy(((1,'redact'),(2,'drop'),(3,'row-id')));plan=self.scan(p);r=self.export(p,expected=plan);out=self.read();self.assertEqual(out,[['COLUMN_1_REDACTED','COLUMN_3_ROW_ID','public'],[dm.REDACTED,'ROW-000001','ok'],[dm.REDACTED,'ROW-000002','yes']]);self.assertEqual(self.src.read_bytes(),before);self.assertEqual(self.dest.stat().st_size,r['output_bytes']);self.assertEqual(r['redacted_data_cells'],2);self.assertEqual(r['dropped_data_cells'],2);self.assertEqual(r['row_id_data_cells'],2);self.assertNotIn(b'secret',self.dest.read_bytes());self.assertNotIn(b'alice-demo',self.dest.read_bytes())
    def test_row_ids_deterministic_by_record_not_value(self):
        self.rows([['a','b','c'],['same','x','keep'],['same','x','keep']]);p=dm.Policy(((1,'row-id'),(2,'row-id')));self.export(p);self.assertEqual(self.read()[1:],[['ROW-000001','ROW-000001','keep'],['ROW-000002','ROW-000002','keep']])
    def test_no_header_preserves_first_data_record(self):
        self.options=dm.InputOptions(delimiter='comma',header=False);self.rows([['secret','x'],['other','y']]);self.export(dm.Policy(((1,'redact'),)));self.assertEqual(self.read(),[[dm.REDACTED,'x'],[dm.REDACTED,'y']])
    def test_header_preservation_requires_explicit(self):
        self.rows([['selected-header','other'],['secret','ok']]);self.export(dm.Policy(((1,'redact'),),keep_selected_headers=True));self.assertEqual(self.read()[0],['selected-header','other'])
    def test_formula_escape_default_with_selected_redaction(self):
        self.rows([['private','=header'],['=selected-secret','-2'],['other','@cmd']]);r=self.export(dm.Policy(((1,'redact'),)));self.assertEqual(self.read(),[['COLUMN_1_REDACTED',"'=header"],[dm.REDACTED,"'-2"],[dm.REDACTED,"'@cmd"]]);self.assertEqual(r['formula_like_source_cells'],4);self.assertEqual(r['formula_cells_escaped'],3)
    def test_formula_preserve_explicit(self):
        self.rows([['a','b'],['secret','=1']]);r=self.export(dm.Policy(((1,'redact'),),escape_formulas=False));self.assertEqual(self.read()[1][1],'=1');self.assertEqual(r['formula_like_output_cells'],1);self.assertEqual(r['formula_cells_escaped'],0)
    def test_ambiguous_multiline_delimiter_does_not_leak_selected_column(self):
        self.src.write_text('name;label,secret\nalice,"PRIVATE_ONE;part1\nPRIVATE_TWO;part2"\nbob,"PRIVATE_THREE;part3\nPRIVATE_FOUR;part4"\n',encoding='utf-8')
        auto=dm.InputOptions();policy=dm.Policy(((2,'redact'),))
        with self.assertRaisesRegex(dm.MaskError,'Multiple plausible'):dm.scan(self.src,auto,policy)
        with self.assertRaises(dm.MaskError):dm.export(self.src,self.dest,auto,policy)
        self.assertFalse(self.dest.exists())
        result=dm.export(self.src,self.dest,self.options,policy)
        self.assertEqual(result['data_rows'],2);self.assertNotIn('PRIVATE_',self.dest.read_text(encoding='utf-8-sig'))
    def test_formula_detection(self):
        for value in ('=1',' -2','\ttext','\ufeff+12','＠a',' \ttext'):self.assertTrue(dm.formula_risky(value))
        self.assertFalse(dm.formula_risky('ordinary'))
    def test_ragged_alignment_blocked(self):
        self.rows([['a','b'],['only'],['x','y','leak']]);p=dm.Policy(((1,'redact'),));plan=self.scan(p);self.assertFalse(plan.report['plan_ready']);self.assertEqual(plan.report['ragged_rows'],2);self.assertIsNone(plan.report['output_bytes']);
        with self.assertRaises(dm.MaskError):self.export(p,expected=plan)
        self.assertFalse(self.dest.exists())
    def test_invalid_actions_rejected(self):
        self.rows([['a','b'],['x','y']]);
        for p in (dm.Policy(),dm.Policy(((3,'redact'),)),dm.Policy(((1,'redact'),(1,'drop'))),dm.Policy(((1,'drop'),(2,'drop')))):
            with self.assertRaises(dm.MaskError):self.scan(p)
    def test_duplicate_headers_select_by_position(self):
        self.rows([['same','same'],['private','keep']]);self.export(dm.Policy(((1,'redact'),)));self.assertEqual(self.read(),[['COLUMN_1_REDACTED','same'],[dm.REDACTED,'keep']])
    def test_output_header_duplicates_reported(self):
        self.rows([['a','COLUMN_1_REDACTED'],['x','y']]);r=self.scan(dm.Policy(((1,'redact'),)));self.assertEqual(r.report['duplicate_output_headers'],1)
    def test_preserve_multiline_untouched_field(self):
        self.rows([['a','b'],['secret','line one\nline two, "quoted"']]);self.export(dm.Policy(((1,'redact'),)));self.assertEqual(self.read()[1],[dm.REDACTED,'line one\nline two, "quoted"'])
    def test_tsv_utf16_and_output_delimiter(self):
        self.options=dm.InputOptions();self.src=self.root/'source.tsv';self.rows([['имя','поле'],['секрет','пример\tтекст']],encoding='utf-16',delimiter='\t');r=self.export(dm.Policy(((1,'redact'),),output_delimiter='tab'));self.assertEqual(r['input_encoding'],'utf-16');self.assertEqual(r['input_delimiter'],'tab');self.assertEqual(self.read('\t')[1],[dm.REDACTED,'пример\tтекст'])
    def test_legacy_requires_explicit_encoding(self):
        self.rows([['имя','поле'],['секрет','пример']],encoding='cp1251');
        with self.assertRaises(dm.MaskError):dm.scan(self.src,dm.InputOptions(delimiter='comma'))
        self.options=dm.InputOptions(encoding='cp1251',delimiter='comma');self.export(dm.Policy(((1,'redact'),)));self.assertEqual(self.read()[1],[dm.REDACTED,'пример'])
    def test_synthetic_preview_never_includes_source_values(self):
        self.rows([['private-header','other'],['secret-a','secret-b']]);r=self.scan(dm.Policy(((1,'redact'),)));text=json.dumps(r.report);self.assertNotIn('private-header',text);self.assertNotIn('secret-a',text);self.assertNotIn('secret-b',text);self.assertIn('SAMPLE_C2_R1',text);self.assertIn(dm.REDACTED,text)
    def test_existing_or_original_refused(self):
        self.rows([['a','b'],['x','y']]);self.dest.write_text('keep');policy=dm.Policy(((1,'redact'),))
        with self.assertRaises(dm.MaskError):self.export(policy)
        with self.assertRaises(dm.MaskError):dm.export(self.src,self.src,self.options,policy)
        self.assertEqual(self.dest.read_text(),'keep')
    def test_source_change_after_preview(self):
        self.rows([['a','b'],['x','y']]);p=dm.Policy(((1,'redact'),));plan=self.scan(p);self.rows([['a','b'],['x','changed']]);
        with self.assertRaisesRegex(dm.MaskError,'changed'):self.export(p,expected=plan)
        self.assertFalse(self.dest.exists())
    def test_same_size_change_detected_by_output_digest(self):
        self.rows([['a','b'],['x','y']]);p=dm.Policy(((1,'redact'),));plan=self.scan(p);self.rows([['a','b'],['x','z']]);
        with mock.patch('datamasker.source_signature',return_value=plan.signature):
            with self.assertRaisesRegex(dm.MaskError,'differs'):self.export(p,expected=plan)
        self.assertFalse(self.dest.exists())
    def test_cancel_before_and_during_staging(self):
        self.rows([['a','b'],['x','y'],['z','w']]);p=dm.Policy(((1,'redact'),));self.options=dm.InputOptions(delimiter='comma',header=False);plan=self.scan(p);e=threading.Event();e.set()
        with self.assertRaises(dm.Cancelled):self.export(p,expected=plan,cancel=e)
        e.clear()
        def progress(n):e.set()
        with self.assertRaises(dm.Cancelled):self.export(p,expected=plan,cancel=e,progress=progress)
        self.assertFalse(self.dest.exists());self.assertFalse(list(self.root.glob('.datamasker-*')))
    def test_fallback_copy_exact_output(self):
        self.rows([['a','b'],['x','y']]);p=dm.Policy(((1,'redact'),));
        with mock.patch('datamasker.os.link',side_effect=OSError('unsupported')):r=self.export(p)
        self.assertEqual(self.dest.stat().st_size,r['output_bytes']);self.assertEqual(self.read()[1],[dm.REDACTED,'y']);self.assertFalse(list(self.root.glob('.datamasker-*')))
    def test_foreign_file_race_not_removed(self):
        self.rows([['a','b'],['x','y']]);p=dm.Policy(((1,'redact'),));
        def race(src,dst):Path(dst).write_text('foreign');raise FileExistsError('race')
        with mock.patch('datamasker.os.link',side_effect=race):
            with self.assertRaises(dm.MaskError):self.export(p)
        self.assertEqual(self.dest.read_text(),'foreign')
    def test_header_only(self):
        self.rows([['a','b']]);r=self.export(dm.Policy(((1,'redact'),)));self.assertEqual(r['data_rows'],0);self.assertEqual(self.read(),[['COLUMN_1_REDACTED','b']])
    def test_empty_and_malformed_rejected(self):
        for data in ('','a,b\n"unterminated,x\n'):
            self.src.write_text(data)
            with self.assertRaises(dm.MaskError):self.scan()
    def test_record_limit(self):
        self.rows([['a','b'],['x','y']]);self.options=dm.InputOptions(delimiter='comma',max_rows=1)
        with self.assertRaises(dm.MaskError):self.scan()
    def test_real_cli_report_preview_export(self):
        self.rows([['private-header','b'],['private-value','x']]);r=self.cli('inspect');self.assertEqual(r.returncode,0,r.stderr);self.assertNotIn('private-header',r.stdout);r=self.cli('preview','--redact','1');self.assertEqual(r.returncode,0,r.stderr);self.assertNotIn('private-value',r.stdout);self.assertFalse(self.dest.exists());r=self.cli('export','--redact','1','--output',self.dest);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(self.read()[1],[dm.REDACTED,'x'])
    def test_cli_explicit_header_reveal(self):
        self.rows([['private-header','b'],['secret','x']]);r=self.cli('inspect','--reveal-headers');self.assertEqual(r.returncode,0,r.stderr);self.assertIn('private-header',r.stdout);self.assertNotIn('secret',r.stdout)

try:import tkinter as tk;import gui
except ImportError:tk=gui=None

@unittest.skipIf(gui is None,'Tk not installed')
class GuiTest(unittest.TestCase):
    def test_real_gui_inspection_when_display_available(self):
        import time
        try:root=tk.Tk()
        except tk.TclError as exc:self.skipTest('No native display: '+str(exc))
        try:
            with tempfile.TemporaryDirectory() as name:
                src=Path(name)/'input.csv';src.write_text('private-header,b\nprivate-value,x\n');app=gui.App(root);app.source=src;app.inspect();deadline=time.monotonic()+15
                while time.monotonic()<deadline and app.inspection is None:root.update();time.sleep(.02)
                self.assertEqual(app.inspection.report['data_rows'],1);self.assertNotIn('private-header',str(app.column_tree.item('1')['values']));app.worker.join(2)
        finally:root.destroy()

if __name__=='__main__':unittest.main()
