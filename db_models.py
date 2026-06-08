from . import db
from datetime import datetime

class ScanLog(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    scan_type   = db.Column(db.String(10))
    input_value = db.Column(db.Text)
    risk_score  = db.Column(db.Float)
    verdict     = db.Column(db.String(20))
    vt_result   = db.Column(db.String(100))
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id':          self.id,
            'scan_type':   self.scan_type,
            'input_value': self.input_value[:80] if self.input_value else '',
            'risk_score':  round((self.risk_score or 0) * 100, 1),
            'verdict':     self.verdict,
            'vt_result':   self.vt_result or 'N/A',
            'timestamp':   self.timestamp.strftime('%d %b %Y %H:%M')
        }