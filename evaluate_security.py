"""Run repeatable integrity evaluation on a temporary database and synthetic files.
Usage: python evaluate_security.py (writes evaluation_results.json).
No existing backups or accounts are touched.
"""
import json
import tempfile
from pathlib import Path
from statistics import mean
from app import create_app, db, services, integrity
from werkzeug.datastructures import FileStorage
from io import BytesIO


def evaluate():
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        app = create_app({'TESTING': True, 'SECRET_KEY':'evaluation-only', 'DATABASE':str(root/'eval.db'), 'STORAGE_DIR':str(root/'storage'), 'SOURCE_DIR':str(root/'fixtures')})
        with app.app_context():
            db.init_db()
            services.create_user('evaluation_admin','EvaluationPass123','admin')
            uid = db.get_db().execute("SELECT id FROM users WHERE username='evaluation_admin'").fetchone()[0]
            asset = services.create_asset('Evaluation asset','Synthetic inputs only',uid)
            for kind, expected in [('healthy','verified'),('same_size_change','corrupted'),('truncated','corrupted'),('appended','corrupted'),('missing','missing')]:
                for i in range(5):
                    data = (f'Synthetic backup {i}\n'.encode()) * (i+1)
                    pid,_ = services.upload_backup(FileStorage(stream=BytesIO(data),filename='sample.txt'),asset,30,'',uid,app.config['STORAGE_DIR'])
                    row = services.get_backup(pid)
                    path = root/'storage'/row['stored_filename']
                    if kind == 'same_size_change': path.write_bytes(bytes([data[0]^1])+data[1:])
                    elif kind == 'truncated': path.write_bytes(data[:len(data)//2])
                    elif kind == 'appended': path.write_bytes(data+b'extra')
                    elif kind == 'missing': path.unlink()
                    result = integrity.verify_backup(pid,app.config['STORAGE_DIR'])
                    cases.append({'input':kind,'expected':expected,'actual':result['status'],'reason':result['reason'],'duration_ms':result['duration_ms'],'pass':expected==result['status']})
    fp=sum(c['expected']=='verified' and c['actual']!='verified' for c in cases)
    fn=sum(c['expected']!='verified' and c['actual']=='verified' for c in cases)
    rules={k:any(c['input']==k and c['pass'] for c in cases) for k in ('healthy','same_size_change','truncated','appended','missing')}
    return {'scope':'Synthetic integrity scenarios only; full system coverage requires pytest results', 'cases':cases,'total':len(cases),'passed':sum(c['pass'] for c in cases),'false_positives':fp,'false_negatives':fn,'false_positive_rate':fp/5,'false_negative_rate':fn/20,'integrity_scenario_coverage':sum(rules.values())/len(rules),'scenario_results':rules,'mean_decision_ms':mean(c['duration_ms'] for c in cases),'max_decision_ms':max(c['duration_ms'] for c in cases)}

if __name__=='__main__':
    result=evaluate()
    Path('evaluation_results.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in result.items() if k!='cases'},indent=2))
    raise SystemExit(0 if result['passed']==result['total'] else 1)
