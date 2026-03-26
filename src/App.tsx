import React, { useState, useEffect, useMemo, useRef } from 'react';
import { 
  Shield, 
  Activity, 
  AlertTriangle, 
  Terminal, 
  Lock, 
  RefreshCw, 
  Zap,
  Cpu,
  Globe,
  MessageSquare,
  X,
  Power,
  Database,
  Server,
  Network,
  Eye,
  Trash2,
  Loader2
} from 'lucide-react';
import { 
  AreaChart,
  Area,
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer
} from 'recharts';
import { format } from 'date-fns';
import { motion, AnimatePresence } from 'motion/react';
import { LogEntry, Threat } from './types';
import { cn } from './lib/utils';
import { LogOut, User, Wifi, WifiOff } from 'lucide-react';

const SYSTEM_STEPS = [
  { id: 1, label: 'Traffic Ingestion', icon: Zap, color: 'text-yellow-500' },
  { id: 2, label: 'Log Parsing', icon: Terminal, color: 'text-blue-400' },
  { id: 3, label: 'Real-time Monitoring', icon: Eye, color: 'text-blue-500' },
  { id: 4, label: 'Anomaly Detection', icon: AlertTriangle, color: 'text-red-500' },
  { id: 5, label: 'AI Threat Scoring', icon: Cpu, color: 'text-purple-400' },
  { id: 6, label: 'Automated Mitigation', icon: Lock, color: 'text-orange-500' },
  { id: 7, label: 'Service Restart & Healing', icon: RefreshCw, color: 'text-green-500' },
  { id: 8, label: 'System Reconfiguration', icon: Activity, color: 'text-green-400' },
];

function SystemFlow({ currentStep = 0 }: { currentStep?: number }) {
  return (
    <div className="flex flex-col gap-2 w-full">
      <div className="flex justify-between items-center px-1">
        <p className="text-[8px] font-black uppercase tracking-[0.2em] text-white/30">System Pipeline Status</p>
        <p className="text-[8px] font-black uppercase tracking-[0.2em] text-blue-400">Step {currentStep || 1}/8</p>
      </div>
      <div className="grid grid-cols-8 gap-1">
        {SYSTEM_STEPS.map((step) => {
          const isActive = currentStep >= step.id;
          const isCurrent = currentStep === step.id;
          return (
            <div key={step.id} className="flex flex-col gap-1 items-center">
              <div className={cn(
                "w-full h-1 transition-all duration-500",
                isActive ? "bg-blue-500" : "bg-white/10",
                isCurrent && "animate-pulse shadow-[0_0_10px_rgba(59,130,246,0.5)]"
              )} />
              <div className={cn(
                "p-1 rounded-sm transition-all duration-500",
                isCurrent ? "bg-blue-500/20 text-blue-400" : isActive ? "text-white/60" : "text-white/10"
              )}>
                <step.icon className="w-3 h-3" />
              </div>
            </div>
          );
        })}
      </div>
      <div className="flex justify-between mt-1">
        <p className={cn(
          "text-[9px] font-black uppercase tracking-tighter transition-all duration-500",
          currentStep > 0 ? "text-blue-400" : "text-white/20"
        )}>
          {currentStep > 0 ? SYSTEM_STEPS[currentStep - 1].label : 'Standby'}
        </p>
      </div>
    </div>
  );
}

export default function App() {
  console.log('[AUTOSHIELD] App Rendering...');
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [threats, setThreats] = useState<Threat[]>([]);
  const [uptime, setUptime] = useState(0);
  const [isMonitoringActive, setIsMonitoringActive] = useState(false);
  const [systemStep, setSystemStep] = useState(0);
  const [activeIp, setActiveIp] = useState<string | null>(null);
  const [selectedThreat, setSelectedThreat] = useState<Threat | null>(null);
  const [isChatOpen, setIsChatOpen] = useState(false);
  const [totalIngested, setTotalIngested] = useState(0);
  const [systemLoad, setSystemLoad] = useState(14);
  const [restartingAsset, setRestartingAsset] = useState<string | null>(null);
  const [isWsConnected, setIsWsConnected] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimeout: NodeJS.Timeout | null = null;

    const connect = () => {
      console.log('[AUTOSHIELD] Initializing WebSocket...');
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${protocol}//${window.location.host}`;
      ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        console.log('[AUTOSHIELD] WebSocket connected');
        setIsWsConnected(true);
        if (reconnectTimeout) {
          clearTimeout(reconnectTimeout);
          reconnectTimeout = null;
        }
      };

      ws.onmessage = (event) => {
        const data = JSON.parse(event.data);
        console.log('[AUTOSHIELD] Received message:', data.type);
        
        if (data.type === 'INIT') {
          setLogs(data.logs);
          setThreats(data.threats);
          setIsMonitoringActive(data.isSimulationRunning);
          setTotalIngested(data.logs.length);
        } else if (data.type === 'NEW_LOG') {
          setLogs(prev => [data.log, ...prev].slice(0, 50));
          setTotalIngested(prev => prev + 1);
          setSystemLoad(prev => Math.min(95, prev + Math.random() * 5));
          if (data.log.status === 'SUSPICIOUS' || data.log.event === 'HONEYPOT_HIT') {
            setActiveIp(data.log.ip);
          }
        } else if (data.type === 'NEW_THREAT') {
          setThreats(prev => {
            if (prev.some(t => t.id === data.threat.id)) return prev;
            return [data.threat, ...prev];
          });
          setActiveIp(data.threat.ip);
        } else if (data.type === 'THREAT_UPDATE') {
          setThreats(prev => prev.map(t => t.id === data.threat.id ? data.threat : t));
          setSelectedThreat(prev => prev?.id === data.threat.id ? data.threat : prev);
          setActiveIp(data.threat.ip);
        } else if (data.type === 'SIMULATION_STATUS') {
          console.log('[AUTOSHIELD] Simulation status updated:', data.running);
          setIsMonitoringActive(data.running);
        } else if (data.type === 'SYSTEM_STEP') {
          setSystemStep(data.step);
          if (data.ip) setActiveIp(data.ip);
        } else if (data.type === 'SYSTEM_RESTART') {
          setRestartingAsset(data.asset);
          setSystemLoad(99);
          setTimeout(() => {
            setRestartingAsset(null);
            setSystemLoad(5);
          }, 3000);
        }
      };

      ws.onerror = (error) => {
        console.error('[AUTOSHIELD] WebSocket error:', error);
      };

      ws.onclose = () => {
        console.log('[AUTOSHIELD] WebSocket closed. Attempting reconnect in 3s...');
        setIsWsConnected(false);
        reconnectTimeout = setTimeout(connect, 3000);
      };
    };

    connect();

    return () => {
      if (ws) ws.close();
      if (reconnectTimeout) clearTimeout(reconnectTimeout);
    };
  }, []);

  useEffect(() => {
    const timer = setInterval(() => setUptime(prev => prev + 1), 1000);
    const loadTimer = setInterval(() => {
      setSystemLoad(prev => {
        const target = isMonitoringActive ? 25 + Math.random() * 15 : 5 + Math.random() * 5;
        return prev + (target - prev) * 0.1;
      });
    }, 2000);
    return () => {
      clearInterval(timer);
      clearInterval(loadTimer);
    };
  }, [isMonitoringActive]);

  const stats = useMemo(() => ({
    totalEvents: logs.length,
    activeThreats: threats.filter(t => t.status === 'DETECTED').length,
    mitigated: threats.filter(t => t.status === 'MITIGATED' || t.status === 'RECOVERED').length,
    threatLevel: threats.some(t => t.severity === 'HIGH' && t.status === 'DETECTED') ? 'CRITICAL' : 
                 threats.some(t => t.status === 'DETECTED') ? 'ELEVATED' : 'STABLE'
  }), [logs, threats]);

  const chartData = useMemo(() => {
    return logs.slice(0, 15).reverse().map((log) => ({
      time: format(new Date(log.timestamp), 'HH:mm:ss'),
      value: log.status === 'FAILED' ? 10 : 2
    }));
  }, [logs]);

  const handleExplain = (threat: Threat) => {
    setSelectedThreat(threat);
    setIsChatOpen(true);
  };

  const toggleMonitoring = () => {
    console.log('[AUTOSHIELD] Toggling monitoring...', { isMonitoringActive, wsState: wsRef.current?.readyState });
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ 
        type: isMonitoringActive ? 'STOP_SIMULATION' : 'START_SIMULATION' 
      }));
    } else {
      console.error('[AUTOSHIELD] Cannot toggle monitoring: WebSocket not open');
    }
  };

  const clearLogs = () => {
    setLogs([]);
  };

  const clearThreats = () => {
    setThreats([]);
    setSelectedThreat(null);
  };

  return (
    <div className="min-h-screen flex flex-col p-4 md:p-6 gap-6 max-w-[1800px] mx-auto bg-[#050505] text-[#e0e0e0] cyber-grid relative">
      <div className="scanline" />
      
      <AnimatePresence>
        {restartingAsset && (
          <motion.div 
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[100] bg-black/90 backdrop-blur-md flex flex-col items-center justify-center gap-6"
          >
            <div className="relative">
              <RefreshCw className="w-16 h-16 text-blue-500 animate-spin" />
              <div className="absolute inset-0 bg-blue-500/20 blur-2xl animate-pulse" />
            </div>
            <div className="text-center">
              <h2 className="text-2xl font-black italic tracking-tighter uppercase glitch-text" data-text="SYSTEM REBOOT">
                SYSTEM REBOOT
              </h2>
              <p className="text-xs font-mono text-blue-400/70 uppercase tracking-[0.3em] mt-2">
                Restarting: {restartingAsset}
              </p>
              <div className="mt-8 w-64 h-1 bg-white/10 rounded-full overflow-hidden">
                <motion.div 
                  initial={{ width: 0 }}
                  animate={{ width: '100%' }}
                  transition={{ duration: 3 }}
                  className="h-full bg-blue-500"
                />
              </div>
              <p className="text-[10px] font-mono text-white/30 uppercase mt-4 animate-pulse">
                Restoring clean state & reconfiguring security protocols...
              </p>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Header */}
      <header className="flex flex-col md:flex-row justify-between items-start md:items-center cyber-border p-6 gap-6">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-green-500/10 border border-green-500/50 cyber-glow">
            <Shield className="w-8 h-8 text-green-500" />
          </div>
          <div>
            <h1 className="text-3xl font-black tracking-tighter uppercase italic glitch-text" data-text="AUTOSHIELD v2.5">
              AUTOSHIELD v2.5
            </h1>
            <p className="text-[10px] font-mono text-green-500/70 uppercase tracking-[0.2em]">
              Autonomous Cyber Defense System // Protocol: X-99
            </p>
          </div>
        </div>
        
        <div className="flex items-center gap-8">
          <div className="flex items-center gap-4 border-r border-white/10 pr-8">
            <div className="text-right">
              <p className="col-header">Connection</p>
              <p className={cn(
                "text-xs font-black font-mono uppercase flex items-center gap-1.5",
                isWsConnected ? "text-green-500" : "text-red-500"
              )}>
                {isWsConnected ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
                {isWsConnected ? 'Online' : 'Offline'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4 border-r border-white/10 pr-8">
            <div className="text-right">
              <p className="col-header">Operator</p>
              <p className="text-xs font-black font-mono text-white/90 truncate max-w-[150px]">
                OPERATOR-01
              </p>
            </div>
            <div className="p-2 bg-blue-500/10 border border-blue-500/30 text-blue-500">
              <User className="w-4 h-4" />
            </div>
          </div>

          <motion.button 
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
            onClick={toggleMonitoring}
            className={cn(
              "px-8 py-3 text-xs font-black uppercase border-2 transition-all flex items-center gap-2 cyber-glow",
              isMonitoringActive 
                ? "border-red-500 text-red-500 bg-red-500/10 hover:bg-red-500/20" 
                : "border-green-500 text-green-500 bg-green-500/10 hover:bg-green-500/20"
            )}
          >
            <Power className="w-4 h-4" />
            {isMonitoringActive ? 'Stop Monitoring' : 'Start Monitoring'}
          </motion.button>

          <div className="flex gap-8 border-l border-white/10 pl-8">
            <div className="text-right">
              <p className="col-header">Threat Status</p>
              <p className={cn(
                "text-sm font-black font-mono uppercase",
                stats.threatLevel === 'CRITICAL' ? "text-red-500 animate-pulse" : 
                stats.threatLevel === 'ELEVATED' ? "text-orange-500" : "text-green-500"
              )}>{stats.threatLevel}</p>
            </div>
            <div className="text-right">
              <p className="col-header">Session Uptime</p>
              <p className="text-sm font-black font-mono text-white/90">
                {String(Math.floor(uptime / 60)).padStart(2, '0')}:
                {String(uptime % 60).padStart(2, '0')}
              </p>
            </div>
          </div>
        </div>
      </header>

      {/* System Pipeline Status */}
      <div className="cyber-border p-6 bg-white/5">
        <div className="flex justify-between items-end mb-6">
          <div>
            <h2 className="text-xs font-black uppercase tracking-[0.3em] text-blue-400 mb-1">Autonomous Defense Pipeline</h2>
            <div className="flex items-center gap-2">
              <p className="text-[10px] font-mono text-white/30 uppercase">Real-time execution of the 8-stage security protocol</p>
              {activeIp && isMonitoringActive && (
                <div className={cn(
                  "flex items-center gap-1.5 px-2 py-0.5 border rounded-sm transition-colors duration-500",
                  threats.some(t => t.ip === activeIp && t.status === 'DETECTED')
                    ? "bg-red-500/10 border-red-500/40"
                    : "bg-blue-500/10 border-blue-500/20"
                )}>
                  <span className={cn(
                    "text-[8px] font-black uppercase tracking-widest",
                    threats.some(t => t.ip === activeIp && t.status === 'DETECTED') ? "text-red-500" : "text-blue-400"
                  )}>
                    {threats.some(t => t.ip === activeIp && t.status === 'DETECTED') ? 'Threat Vector:' : 'Tracking IP:'}
                  </span>
                  <span className="text-[8px] font-mono text-white/70">{activeIp}</span>
                  {threats.some(t => t.ip === activeIp && t.status === 'DETECTED') && (
                    <div className="w-1 h-1 rounded-full bg-red-500 animate-ping" />
                  )}
                </div>
              )}
            </div>
          </div>
          <div className="flex gap-4">
            <div className="flex items-center gap-2">
              <div className="w-2 h-2 rounded-full bg-blue-500 cyber-glow" />
              <span className="text-[9px] font-black uppercase text-white/50">Active Stage</span>
            </div>
          </div>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-4">
          {SYSTEM_STEPS.map((step, i) => {
            const isProcessing = isMonitoringActive && systemStep === step.id;
            const isCompleted = isMonitoringActive && systemStep > step.id;
            
            return (
              <motion.div 
                key={step.id}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.05 }}
                className={cn(
                  "cyber-border p-4 flex flex-col gap-3 relative overflow-hidden transition-all duration-500",
                  isProcessing ? "border-blue-500 bg-blue-500/10 shadow-[0_0_15px_rgba(59,130,246,0.2)]" : 
                  isCompleted ? "border-blue-500/30 bg-blue-500/5" : "border-white/5 opacity-40"
                )}
              >
                {isProcessing && (
                  <motion.div 
                    initial={{ x: '-100%' }}
                    animate={{ x: '100%' }}
                    transition={{ repeat: Infinity, duration: 1.5, ease: "linear" }}
                    className="absolute top-0 left-0 w-full h-[1px] bg-blue-400"
                  />
                )}
                <div className="flex justify-between items-start">
                  <span className={cn(
                    "text-[10px] font-black font-mono",
                    isProcessing || isCompleted ? "text-blue-400" : "text-white/20"
                  )}>0{step.id}</span>
                  <step.icon className={cn(
                    "w-4 h-4", 
                    isProcessing ? "text-blue-400 animate-pulse" : 
                    isCompleted ? "text-blue-400/60" : "text-white/20"
                  )} />
                </div>
                <p className={cn(
                  "text-[10px] font-black uppercase leading-tight tracking-tighter",
                  isProcessing ? "text-white" : 
                  isCompleted ? "text-white/70" : "text-white/30"
                )}>{step.label}</p>
              </motion.div>
            );
          })}
        </div>
      </div>

      {/* Main Content */}
      <main className="grid grid-cols-1 lg:grid-cols-12 gap-6 flex-1">
        
        {/* Left: Monitoring */}
        <div className="lg:col-span-8 flex flex-col gap-6">
          
          {/* Stats Bento */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { label: 'Ingested Logs', value: totalIngested, icon: Terminal, color: 'text-blue-400' },
              { label: 'Active Threats', value: stats.activeThreats, icon: AlertTriangle, color: 'text-red-500' },
              { label: 'Mitigated', value: stats.mitigated, icon: Lock, color: 'text-green-500' },
              { label: 'System Load', value: `${systemLoad.toFixed(1)}%`, icon: Cpu, color: 'text-purple-400' },
            ].map((stat, i) => (
              <motion.div 
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: i * 0.1 }}
                key={i} 
                className="cyber-border p-4 flex flex-col justify-between h-28 group hover:bg-white/5 transition-colors"
              >
                <div className="flex justify-between items-start">
                  <p className="col-header">{stat.label}</p>
                  <stat.icon className={cn("w-4 h-4 opacity-50 group-hover:opacity-100 transition-opacity", stat.color)} />
                </div>
                <p className="text-3xl font-black font-mono leading-none tracking-tighter">{stat.value}</p>
              </motion.div>
            ))}
          </div>

          {/* Traffic Visualization */}
          <div className="cyber-border p-6 h-[350px] overflow-hidden">
            <div className="flex justify-between items-center mb-6">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-green-500" />
                <p className="col-header text-green-500">Neural Traffic Analysis</p>
              </div>
              <div className="flex gap-4">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 rounded-full bg-green-500 cyber-glow" />
                  <span className="text-[10px] uppercase font-bold text-white/50">Packets</span>
                </div>
              </div>
            </div>
            <div className="h-full w-full">
              <ResponsiveContainer width="100%" height="80%">
                <AreaChart data={chartData}>
                  <defs>
                    <linearGradient id="colorValue" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#00ff00" stopOpacity={0.3}/>
                      <stop offset="95%" stopColor="#00ff00" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgba(0, 255, 0, 0.1)" />
                  <XAxis dataKey="time" hide />
                  <YAxis hide />
                  <Tooltip 
                    contentStyle={{ backgroundColor: '#111', border: '1px solid #222', borderRadius: '0', color: '#00ff00' }}
                    itemStyle={{ color: '#00ff00', fontFamily: 'monospace', fontSize: '10px' }}
                  />
                  <Area 
                    type="monotone" 
                    dataKey="value" 
                    stroke="#00ff00" 
                    fillOpacity={1} 
                    fill="url(#colorValue)" 
                    strokeWidth={2}
                    animationDuration={500}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Log Stream */}
          <div className="cyber-border flex flex-col flex-1 min-h-[450px]">
            <div className="p-4 border-b border-white/10 bg-white/5 flex justify-between items-center">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-blue-400" />
                <h2 className="text-xs font-black uppercase tracking-[0.2em]">Kernel Log Stream</h2>
              </div>
              <div className="flex items-center gap-3">
                <button 
                  onClick={clearLogs}
                  className="p-1 hover:text-red-500 transition-colors opacity-30 hover:opacity-100"
                  title="Clear Log Stream"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
                <div className="flex items-center gap-1">
                  <div className={cn("w-2 h-2 rounded-full", isMonitoringActive ? "bg-green-500 animate-pulse" : "bg-red-500")} />
                  <span className="text-[10px] font-mono uppercase opacity-50">{isMonitoringActive ? 'Active' : 'Offline'}</span>
                </div>
              </div>
            </div>
            <div className="overflow-auto flex-1 font-mono">
              <div className="grid grid-cols-[180px_1fr_1fr_140px] px-6 py-3 border-b border-white/5 bg-white/5 sticky top-0 z-20 backdrop-blur-md">
                <span className="col-header">Timestamp</span>
                <span className="col-header">Source Node</span>
                <span className="col-header">Event Vector</span>
                <span className="col-header">Priority</span>
              </div>
              <div className="flex flex-col">
                <AnimatePresence initial={false}>
                  {logs.map((log) => (
                    <motion.div 
                      key={log.id}
                      initial={{ opacity: 0, x: -20 }}
                      animate={{ opacity: 1, x: 0 }}
                      exit={{ opacity: 0 }}
                      className="data-row grid-cols-[180px_1fr_1fr_140px] hover:bg-white/5 border-b border-white/5"
                    >
                      <span className="text-[10px] opacity-40">{format(new Date(log.timestamp), 'HH:mm:ss OOOO')}</span>
                      <span className="text-xs font-bold text-white/80">{log.ip}</span>
                      <span className="text-xs opacity-70">{log.event}</span>
                      <div className="flex items-center gap-2">
                        <span className={cn(
                          "text-[9px] font-black px-2 py-0.5 border uppercase",
                          log.status === 'FAILED' ? "border-red-500 text-red-500 bg-red-500/10" : "border-green-500 text-green-500 bg-green-500/10"
                        )}>{log.status}</span>
                        <span className="text-[8px] opacity-30 uppercase font-black">
                          P-{log.status === 'FAILED' ? '02' : '05'}
                        </span>
                      </div>
                    </motion.div>
                  ))}
                </AnimatePresence>
              </div>
            </div>
          </div>
        </div>

        {/* Right: Intelligence */}
        <div className="lg:col-span-4 flex flex-col gap-6">
          
          {/* Threat Intel */}
          <div className="cyber-border flex flex-col h-full overflow-hidden">
            <div className="p-4 border-b border-white/10 bg-white/5 flex justify-between items-center">
              <div className="flex items-center justify-between w-full">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-red-500" />
                  <h2 className="text-xs font-black uppercase tracking-[0.2em]">Threat Intelligence</h2>
                </div>
                <button 
                  onClick={clearThreats}
                  className="p-1 hover:text-red-500 transition-colors opacity-30 hover:opacity-100"
                  title="Clear Threat History"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </div>
            </div>
            
            <div className="p-4 flex flex-col gap-4 overflow-auto custom-scrollbar">
              <AnimatePresence>
                {threats.length === 0 ? (
                  <motion.div 
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 0.3 }}
                    className="flex flex-col items-center justify-center py-32"
                  >
                    <Eye className="w-16 h-16 mb-4 text-green-500" />
                    <p className="text-[10px] uppercase font-black tracking-widest">Scanning for anomalies...</p>
                  </motion.div>
                ) : (
                  threats.map((threat) => (
                    <motion.div 
                      key={threat.id}
                      initial={{ opacity: 0, scale: 0.95 }}
                      animate={{ opacity: 1, scale: 1 }}
                      className={cn(
                        "cyber-border p-5 bg-white/5 flex flex-col gap-4 relative transition-all",
                        threat.status === 'DETECTED' ? "border-red-500/50" : "border-white/10"
                      )}
                    >
                      <div className="flex justify-between items-start">
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <p className="text-[9px] font-mono text-white/30">{threat.id}</p>
                            {threat.affectedAsset.includes('Honeypot') && (
                              <span className="text-[8px] font-black uppercase text-purple-400 bg-purple-400/10 px-1.5 py-0.5 border border-purple-400/30 cyber-glow">
                                Deception Trap
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-2">
                            <h3 className="text-sm font-black uppercase italic text-white/90">{threat.type}</h3>
                            {threat.hitCount && threat.hitCount > 1 && (
                              <span className="bg-red-500/20 text-red-400 text-[8px] px-1.5 py-0.5 border border-red-500/30 font-mono font-bold animate-pulse">
                                x{threat.hitCount}
                              </span>
                            )}
                          </div>
                        </div>
                        <div className={cn(
                          "text-[9px] font-black font-mono px-2 py-1 border uppercase cyber-glow",
                          threat.severity === 'HIGH' ? "border-red-500 text-red-500" : 
                          threat.severity === 'MEDIUM' ? "border-orange-500 text-orange-500" :
                          "border-blue-500 text-blue-500"
                        )}>
                          PRIORITY: {threat.severity}
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-4 border-y border-white/5 py-3">
                        <div>
                          <p className="col-header">Source IP</p>
                          <p className="text-xs font-mono font-bold text-white/70">{threat.ip}</p>
                        </div>
                        <div>
                          <p className="col-header">Affected Asset</p>
                          <p className="text-xs font-mono font-bold text-white/70">{threat.affectedAsset}</p>
                        </div>
                      </div>

                      <div className="flex flex-col gap-3">
                        <SystemFlow currentStep={threat.currentStep} />
                        
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <div className={cn(
                              "w-2 h-2 rounded-full",
                              threat.status === 'DETECTED' ? "bg-red-500 animate-pulse cyber-glow" : 
                              threat.status === 'MITIGATED' ? "bg-orange-500" : "bg-green-500"
                            )} />
                            <span className="text-[10px] font-black uppercase tracking-tighter">{threat.status}</span>
                            {threat.currentStep === 7 && (
                              <div className="flex items-center gap-1 ml-2">
                                <RefreshCw className="w-2 h-2 text-green-500 animate-spin" />
                                <span className="text-[8px] font-black uppercase text-green-500">Healing...</span>
                              </div>
                            )}
                          </div>
                          <button 
                            onClick={() => handleExplain(threat)}
                            className="flex items-center gap-1 text-[9px] font-black uppercase text-blue-400 hover:text-blue-300 transition-colors"
                          >
                            <MessageSquare className="w-3 h-3" />
                            AI Analysis
                          </button>
                        </div>
                        
                        {threat.actionTaken && (
                          <div className="bg-black/40 border border-white/5 p-3 flex flex-col gap-2">
                            <div className="flex items-center gap-2">
                              <RefreshCw className="w-3 h-3 text-blue-400 animate-spin-slow" />
                              <p className="text-[8px] font-black uppercase text-blue-400/70 tracking-widest">Autonomous Response Pipeline</p>
                            </div>
                            <div className="flex flex-col gap-1.5">
                              {threat.actionTaken.split('|').map((step, i) => (
                                <div key={i} className="flex gap-2 items-start">
                                  <div className="w-1 h-1 bg-blue-400 rounded-full mt-1.5 shrink-0" />
                                  <p className="text-[9px] font-mono leading-tight text-white/60">
                                    {step.trim()}
                                  </p>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </motion.div>
                  ))
                )}
              </AnimatePresence>
            </div>
          </div>

          {/* Infrastructure Health */}
          <div className="cyber-border p-6 bg-white/5">
            <p className="col-header mb-6">Infrastructure Integrity</p>
            <div className="flex flex-col gap-5">
              {[
                { label: 'Auth Service', icon: Lock, status: 'SECURE' },
                { label: 'Database Cluster', icon: Database, status: 'SYNCED' },
                { label: 'Web Gateway', icon: Globe, status: 'FILTERED' },
                { label: 'Internal API', icon: Server, status: 'STABLE' },
                { label: 'Edge Network', icon: Network, status: 'ACTIVE' },
                { label: 'Honeypot Server', icon: Shield, status: 'DECEPTION_ACTIVE' },
              ].map((node, i) => (
                <div key={i} className="flex justify-between items-center group">
                  <div className="flex items-center gap-3">
                    <node.icon className="w-4 h-4 text-white/30 group-hover:text-green-500 transition-colors" />
                    <span className="text-xs font-mono text-white/60">{node.label}</span>
                  </div>
                  <span className={cn(
                    "text-[9px] font-black bg-green-500/10 px-2 py-0.5 border border-green-500/20",
                    node.status.includes('DECEPTION') ? "text-purple-400 border-purple-400/30 bg-purple-400/10" : "text-green-500"
                  )}>
                    {node.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

        </div>
      </main>

      {/* AI Modal */}
      <AnimatePresence>
        {isChatOpen && selectedThreat && (
          <motion.div 
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center p-4 z-50"
          >
            <motion.div 
              initial={{ scale: 0.9, y: 20 }}
              animate={{ scale: 1, y: 0 }}
              exit={{ scale: 0.9, y: 20 }}
              className="bg-[#111] border border-white/20 w-full max-w-lg flex flex-col cyber-glow"
            >
              <div className="p-4 border-b border-white/10 bg-white/5 flex justify-between items-center">
                <div className="flex items-center gap-2">
                  <Zap className="w-4 h-4 text-blue-400" />
                  <h2 className="text-xs font-black uppercase tracking-[0.2em]">AI Decision Matrix</h2>
                </div>
                <button onClick={() => { setIsChatOpen(false); setSelectedThreat(null); }} className="hover:text-red-500 transition-colors">
                  <X className="w-5 h-5" />
                </button>
              </div>
              <div className="p-8 flex flex-col gap-6">
                <div className="grid grid-cols-2 gap-6">
                  <div className="flex flex-col gap-1">
                    <p className="col-header">Vector ID</p>
                    <p className="text-sm font-black font-mono text-white/90">{selectedThreat.id}</p>
                  </div>
                  <div className="flex flex-col gap-1">
                    <p className="col-header">Classification</p>
                    <p className="text-sm font-black uppercase text-white/90">{selectedThreat.type}</p>
                  </div>
                </div>
                
                <div className="bg-black border border-white/10 p-5 font-mono text-xs leading-relaxed relative overflow-hidden">
                  <div className="absolute top-0 left-0 w-1 h-full bg-blue-500" />
                  <p className="mb-3 text-blue-400 font-black uppercase tracking-widest text-[9px]">Neural Analysis Output:</p>
                  <p className="text-white/70 italic">
                    "{selectedThreat.aiExplanation || "Decoding behavioral heuristics..."}"
                  </p>
                </div>

                <div className="flex flex-col gap-2">
                  <div className="flex justify-between items-center">
                    <p className="col-header">Confidence Rating</p>
                    <p className="text-[10px] font-black font-mono text-blue-400">{(selectedThreat.confidence * 100).toFixed(1)}%</p>
                  </div>
                  <div className="w-full bg-white/5 h-1.5 overflow-hidden">
                    <motion.div 
                      initial={{ width: 0 }}
                      animate={{ width: `${selectedThreat.confidence * 100}%` }}
                      transition={{ duration: 1, ease: "easeOut" }}
                      className="bg-blue-500 h-full cyber-glow" 
                    />
                  </div>
                </div>

                <motion.button 
                  whileHover={{ scale: 1.02 }}
                  whileTap={{ scale: 0.98 }}
                  onClick={() => setIsChatOpen(false)}
                  className="mt-4 border border-white/20 bg-white/5 text-white py-3 text-xs font-black uppercase hover:bg-white hover:text-black transition-all"
                >
                  Close Matrix
                </motion.button>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Footer */}
      <footer className="border-t border-white/10 pt-6 flex justify-between items-center text-[9px] font-mono opacity-30 uppercase tracking-[0.3em]">
        <p>© 2026 AUTOSHIELD DEFENSE // SECURE_LINK_ESTABLISHED</p>
        <div className="flex gap-6">
          <span>ENCRYPT: AES-512</span>
          <span>AUTH: MULTI-FACTOR</span>
        </div>
      </footer>
    </div>
  );
}
