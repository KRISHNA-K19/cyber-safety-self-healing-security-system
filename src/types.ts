export type Severity = 'LOW' | 'MEDIUM' | 'HIGH';

export interface LogEntry {
  id: string;
  timestamp: Date;
  ip: string;
  event: string;
  status: 'SUCCESS' | 'FAILED' | 'SUSPICIOUS';
  details: string;
}

export interface Threat {
  id: string;
  ip: string;
  type: string;
  affectedAsset: string;
  severity: Severity;
  confidence: number;
  status: 'DETECTED' | 'MITIGATED' | 'RECOVERED';
  timestamp: Date;
  actionTaken?: string;
  aiExplanation?: string;
  currentStep?: number;
  hitCount?: number;
}

export interface SystemStats {
  totalLogs: number;
  activeThreats: number;
  mitigatedThreats: number;
  uptime: string;
}
