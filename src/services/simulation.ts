import { LogEntry, Threat, Severity } from '../types';

const IPS = ['192.168.1.1', '10.0.0.5', '172.16.0.10', '45.33.22.11', '8.8.8.8'];
const EVENTS = [
  'User Login',
  'File Access',
  'API Request',
  'SSH Connection',
  'Database Query'
];

const ATTACK_TYPES = [
  { type: 'Brute Force Attack', asset: 'Auth Service', baseSeverity: 'MEDIUM' as Severity },
  { type: 'DDoS Attack', asset: 'Public Web Gateway', baseSeverity: 'HIGH' as Severity },
  { type: 'Malware Injection', asset: 'File Storage', baseSeverity: 'HIGH' as Severity },
  { type: 'Phishing Attempt', asset: 'Internal API', baseSeverity: 'LOW' as Severity },
  { type: 'SQL Injection', asset: 'Database Cluster', baseSeverity: 'HIGH' as Severity }
];

export class SimulationService {
  private logs: LogEntry[] = [];
  private threats: Threat[] = [];
  private onUpdate: (logs: LogEntry[], threats: Threat[]) => void;

  constructor(onUpdate: (logs: LogEntry[], threats: Threat[]) => void) {
    this.onUpdate = onUpdate;
  }

  start() {
    setInterval(() => this.generateLog(), 2000);
  }

  private generateLog() {
    const isSuspicious = Math.random() > 0.8;
    const ip = IPS[Math.floor(Math.random() * IPS.length)];
    
    const newLog: LogEntry = {
      id: Math.random().toString(36).substr(2, 9),
      timestamp: new Date(),
      ip: ip,
      event: EVENTS[Math.floor(Math.random() * EVENTS.length)],
      status: isSuspicious ? 'FAILED' : 'SUCCESS',
      details: isSuspicious ? 'Anomalous behavior detected' : 'Normal system activity'
    };

    this.logs = [newLog, ...this.logs].slice(0, 50);
    
    if (isSuspicious) {
      this.detectThreat(newLog);
    }

    this.onUpdate(this.logs, this.threats);
  }

  private detectThreat(log: LogEntry) {
    const recentFailures = this.logs.filter(l => l.ip === log.ip && l.status === 'FAILED').length;
    
    if (recentFailures >= 3) {
      const existingThreat = this.threats.find(t => t.ip === log.ip && t.status === 'DETECTED');
      if (!existingThreat) {
        const attack = ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)];
        const severity: Severity = recentFailures > 5 ? 'HIGH' : attack.baseSeverity;
        
        const newThreat: Threat = {
          id: `T-${Math.random().toString(36).substr(2, 4).toUpperCase()}`,
          ip: log.ip,
          type: attack.type,
          affectedAsset: attack.asset,
          severity: severity,
          confidence: 0.85 + (Math.random() * 0.1),
          status: 'DETECTED',
          timestamp: new Date()
        };
        this.threats = [newThreat, ...this.threats];
        
        if (severity === 'HIGH') {
          this.autoRespond(newThreat);
        }
      }
    }
  }

  private autoRespond(threat: Threat) {
    setTimeout(() => {
      this.threats = this.threats.map(t => 
        t.id === threat.id 
          ? { ...t, status: 'MITIGATED', actionTaken: `IP ${t.ip} blocked via Firewall` } 
          : t
      );
      this.onUpdate(this.logs, this.threats);

      // Self-healing after mitigation
      setTimeout(() => {
        this.threats = this.threats.map(t => 
          t.id === threat.id 
            ? { ...t, status: 'RECOVERED', actionTaken: `System restored. IP ${t.ip} remains in blacklist.` } 
            : t
        );
        this.onUpdate(this.logs, this.threats);
      }, 5000);
    }, 3000);
  }
}
