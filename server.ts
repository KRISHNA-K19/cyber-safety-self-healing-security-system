import express from 'express';
import { createServer } from 'http';
import { WebSocketServer, WebSocket } from 'ws';
import { createServer as createViteServer } from 'vite';
import path from 'path';
import { fileURLToPath } from 'url';
import { createClient } from '@supabase/supabase-js';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Initialize Supabase
const supabaseUrl = process.env.SUPABASE_URL || '';
const supabaseKey = process.env.SUPABASE_ANON_KEY || '';

if (!supabaseUrl || !supabaseKey) {
  console.warn('[AUTOSHIELD] Supabase credentials missing in backend. Please configure SUPABASE_URL and SUPABASE_ANON_KEY in Settings > Secrets.');
}

// Use a placeholder URL if missing to prevent "supabaseUrl is required" crash
const supabase = createClient(
  supabaseUrl || 'https://placeholder.supabase.co',
  supabaseKey || 'placeholder'
);

async function startServer() {
  const app = express();
  const server = createServer(app);
  const wss = new WebSocketServer({ server });

  // --- AI & SECURITY LOGIC ---
  
  interface Log {
    id: string;
    timestamp: Date;
    ip: string;
    event: string;
    status: 'SUCCESS' | 'FAILED' | 'SUSPICIOUS';
    details: string;
  }

  interface Threat {
    id: string;
    ip: string;
    type: string;
    affectedAsset: string;
    severity: 'LOW' | 'MEDIUM' | 'HIGH';
    confidence: number;
    status: 'DETECTED' | 'MITIGATED' | 'RECOVERED';
    timestamp: Date;
    actionTaken?: string;
    aiExplanation?: string;
    currentStep: number; // 1-8 based on the user flow
    hitCount: number;
  }

  let logs: Log[] = [];
  let threats: Threat[] = [];
  let isSimulationRunning = false;
  let simulationInterval: NodeJS.Timeout | null = null;

  // Load initial data from Supabase
  async function loadInitialData() {
    if (!supabaseUrl || !supabaseKey) {
      console.warn('[AUTOSHIELD] Supabase credentials missing. Skipping initial data load.');
      return;
    }

    try {
      const { data: logsData, error: logsError } = await supabase
        .from('logs')
        .select('*')
        .order('timestamp', { ascending: false })
        .limit(50);
      
      if (logsError) throw logsError;
      logs = (logsData || []).map(l => ({ ...l, timestamp: new Date(l.timestamp) }));

      const { data: threatsData, error: threatsError } = await supabase
        .from('threats')
        .select('*')
        .order('timestamp', { ascending: false })
        .limit(20);
      
      if (threatsError) throw threatsError;
      
      const uniqueThreats = new Map();
      (threatsData || []).forEach(t => {
        if (!uniqueThreats.has(t.id)) {
          uniqueThreats.set(t.id, { 
            id: t.id,
            ip: t.ip,
            type: t.type,
            affectedAsset: t.affected_asset || t.affectedAsset,
            severity: t.severity,
            confidence: t.confidence,
            status: t.status,
            timestamp: new Date(t.timestamp),
            actionTaken: t.action_taken || t.actionTaken,
            aiExplanation: t.ai_explanation || t.aiExplanation,
            currentStep: t.status === 'RECOVERED' ? 8 : (t.status === 'MITIGATED' ? 7 : 4),
            hitCount: t.hit_count || 1
          });
        }
      });
      threats = Array.from(uniqueThreats.values());

      console.log('[AUTOSHIELD] Initial data loaded from Supabase');
    } catch (error: any) {
      console.error('[AUTOSHIELD] Error loading initial data:', error.message || JSON.stringify(error));
    }
  }

  await loadInitialData();

  const IPS = ['192.168.1.1', '10.0.0.5', '172.16.0.10', '45.33.22.11', '8.8.8.8', '185.22.33.44'];
  const ASSETS = ['Auth Service', 'Public Web Gateway', 'File Storage', 'Internal API', 'Database Cluster', 'Honeypot Server (Deception)'];
  const ATTACKS = [
    { type: 'Brute Force Attack', asset: 'Auth Service', level: 'LOW', event: 'FAILED_LOGIN' },
    { type: 'Brute Force Attack', asset: 'Auth Service', level: 'MEDIUM', event: 'FAILED_LOGIN' },
    { type: 'Brute Force Attack', asset: 'Auth Service', level: 'HIGH', event: 'FAILED_LOGIN' },
    { type: 'DDoS Attack', asset: 'Public Web Gateway', level: 'LOW', event: 'SUSPICIOUS_TRAFFIC' },
    { type: 'DDoS Attack', asset: 'Public Web Gateway', level: 'MEDIUM', event: 'SUSPICIOUS_TRAFFIC' },
    { type: 'DDoS Attack', asset: 'Public Web Gateway', level: 'HIGH', event: 'SUSPICIOUS_TRAFFIC' },
    { type: 'SQL Injection', asset: 'Database Cluster', level: 'LOW', event: 'MALICIOUS_QUERY' },
    { type: 'SQL Injection', asset: 'Database Cluster', level: 'MEDIUM', event: 'MALICIOUS_QUERY' },
    { type: 'SQL Injection', asset: 'Database Cluster', level: 'HIGH', event: 'MALICIOUS_QUERY' },
    { type: 'Malware Injection', asset: 'File Storage', level: 'HIGH', event: 'UNAUTHORIZED_UPLOAD' },
    { type: 'Reconnaissance', asset: 'Honeypot Server (Deception)', level: 'HIGH', event: 'HONEYPOT_HIT' }
  ];

  function broadcast(data: any) {
    console.log(`[AUTOSHIELD] Broadcasting: ${data.type}`);
    wss.clients.forEach((client) => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(data));
      }
    });
  }

  wss.on('connection', (ws) => {
    ws.send(JSON.stringify({ type: 'INIT', isSimulationRunning, logs, threats }));
    
    ws.on('message', (message) => {
      console.log('[AUTOSHIELD] Received message:', message.toString());
      const data = JSON.parse(message.toString());
      if (data.type === 'START_SIMULATION') {
        console.log('[AUTOSHIELD] Starting simulation...');
        startSimulation();
      } else if (data.type === 'STOP_SIMULATION') {
        console.log('[AUTOSHIELD] Stopping simulation...');
        stopSimulation();
      }
    });
  });

  function startSimulation() {
    if (isSimulationRunning) return;
    isSimulationRunning = true;
    broadcast({ type: 'SIMULATION_STATUS', running: true });
    
    // Background noise simulation (Multiple IPs)
    simulationInterval = setInterval(() => {
      generateLog();
    }, 2500);

    console.log('[AUTOSHIELD] Real-time monitoring active with background noise');
  }

  function stopSimulation() {
    if (!isSimulationRunning) return;
    isSimulationRunning = false;
    if (simulationInterval) {
      clearInterval(simulationInterval);
      simulationInterval = null;
    }
    broadcast({ type: 'SIMULATION_STATUS', running: false });
    console.log('[AUTOSHIELD] Monitoring paused');
  }

  /**
   * AI Prioritization Model
   * 
   * How threat scoring works:
   * 1. Severity is initially mapped from the attack intensity level (LOW/MEDIUM/HIGH).
   * 2. A base score is calculated (0.2, 0.5, 0.8).
   * 3. Behavioral variance is added based on the number of recent failures from the same IP.
   * 4. Honeypot hits are given absolute priority (HIGH severity, 99% confidence).
   */
  function aiPrioritize(ip: string, recentFailures: number, attackType: string, level: string, asset: string): { severity: 'LOW' | 'MEDIUM' | 'HIGH', confidence: number, explanation: string } {
    let score = 0;
    if (level === 'HIGH') score = 0.8;
    else if (level === 'MEDIUM') score = 0.5;
    else score = 0.2;

    // Honeypot hits are always high priority and high confidence
    if (asset.includes('Honeypot')) {
      return {
        severity: 'HIGH',
        confidence: 0.99,
        explanation: `CRITICAL: Honeypot trap triggered by ${ip}. Any interaction with this asset is 100% malicious. Initiating deception and tracking protocols.`
      };
    }

    // Add some variance based on failures
    score += (recentFailures * 0.02);
    
    const confidence = 0.90 + (Math.random() * 0.08);
    let severity: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW';
    
    if (score > 0.7) severity = 'HIGH';
    else if (score > 0.4) severity = 'MEDIUM';

    const explanation = `AI Model identified ${attackType} (${level} intensity) from ${ip}. Behavioral analysis confirms ${severity} priority based on vector complexity and frequency. Confidence: ${(confidence * 100).toFixed(1)}%.`;

    return { severity, confidence, explanation };
  }

  /**
   * Automated Response Pipeline
   * 
   * How automated response works:
   * 1. Nuanced actions are selected based on threat type and severity.
   * 2. Step 6: Mitigation is applied (e.g., rate limiting, IP blocking, quarantine).
   * 3. Step 7: Self-healing is triggered for MEDIUM/HIGH threats (e.g., service restart).
   * 4. Step 8: Dashboard is updated with the final recovery state.
   */
  async function automatedResponse(threat: Threat) {
    console.log(`[AUTOSHIELD] Step 6: Automated Response for ${threat.id} (Type: ${threat.type}, Severity: ${threat.severity})...`);
    threat.currentStep = 6;
    broadcast({ type: 'SYSTEM_STEP', step: 6, ip: threat.ip });
    broadcast({ type: 'THREAT_UPDATE', threat });

    let action = '';
    let status: 'DETECTED' | 'MITIGATED' | 'RECOVERED' = 'MITIGATED';

    // Nuanced Response Logic
    if (threat.affectedAsset.includes('Honeypot')) {
      action = '[DECEPTION] Honeypot triggered. Engaging shadow-session to record attacker techniques. IP flagged for global blacklist.';
      status = 'MITIGATED';
    } else if (threat.type.includes('DDoS')) {
      if (threat.severity === 'LOW') {
        action = '[MONITOR] Traffic volume elevated. Monitoring for pattern escalation.';
        status = 'RECOVERED';
      } else if (threat.severity === 'MEDIUM') {
        action = '[RATE_LIMIT] Applying 100 req/sec rate limit to IP via Edge Gateway.';
      } else {
        action = '[BLOCK] High-volume DDoS detected. IP blocked at Edge Firewall.';
      }
    } else if (threat.type.includes('Malware')) {
      if (threat.severity === 'LOW') {
        action = '[SCAN] Suspicious file signature detected. Cleaned by real-time AV.';
        status = 'RECOVERED';
      } else if (threat.severity === 'MEDIUM') {
        action = '[QUARANTINE] File moved to secure sandbox. Analysis in progress.';
      } else {
        action = '[ISOLATION] Active malware detected. Isolating host and terminating processes.';
      }
    } else if (threat.type.includes('Brute Force')) {
      if (threat.severity === 'LOW') {
        action = '[LOG] Multiple failed logins. Pattern logged for correlation.';
        status = 'RECOVERED';
      } else if (threat.severity === 'MEDIUM') {
        action = '[LOCKOUT] Account locked for 30 minutes due to suspicious login attempts.';
      } else {
        action = '[BLOCK] Automated brute force detected. IP blocked and credentials invalidated.';
      }
    } else if (threat.type.includes('SQL Injection')) {
      if (threat.severity === 'LOW') {
        action = '[WAF] Malformed query detected. Blocked by WAF rule.';
        status = 'RECOVERED';
      } else if (threat.severity === 'MEDIUM') {
        action = '[CHALLENGE] SQLi pattern detected. Presenting CAPTCHA challenge to session.';
      } else {
        action = '[TERMINATE] Critical SQLi attempt. Session terminated and IP blacklisted.';
      }
    } else {
      // Default fallback
      action = `[ACTION] Automated mitigation applied for ${threat.type}.`;
    }

    // Step 6: Apply Action
    const responseDelay = threat.affectedAsset.includes('Honeypot') ? 300 : 1500;
    setTimeout(async () => {
      threat.status = status;
      threat.actionTaken = action;
      
      try {
        await supabase.from('threats').update({ 
          status: threat.status, 
          action_taken: threat.actionTaken 
        }).eq('id', threat.id);
      } catch (err: any) {
        console.error(`[AUTOSHIELD] Error updating threat ${threat.id} (MITIGATED):`, err.message || JSON.stringify(err));
      }

      broadcast({ type: 'THREAT_UPDATE', threat });

      if (status === 'RECOVERED') {
        threat.currentStep = 8;
        broadcast({ type: 'SYSTEM_STEP', step: 8 });
        return;
      }

      // Step 7: Self-Healing (for MEDIUM/HIGH)
      setTimeout(async () => {
        console.log(`[AUTOSHIELD] Step 7: Self-Healing for ${threat.id}...`);
        threat.currentStep = 7;
        broadcast({ type: 'SYSTEM_STEP', step: 7, ip: threat.ip });
        
        let healingAction = '';
        if (threat.severity === 'HIGH') {
          healingAction = ` | [RESTART] Initiating service reboot for ${threat.affectedAsset}...`;
          // Broadcast a system restart event to the frontend
          broadcast({ type: 'SYSTEM_RESTART', asset: threat.affectedAsset });
        } else {
          healingAction = ` | [VERIFY] Verifying system integrity and clearing caches...`;
        }
        
        threat.actionTaken = `${threat.actionTaken}${healingAction}`;
        
        try {
          await supabase.from('threats').update({ action_taken: threat.actionTaken }).eq('id', threat.id);
        } catch (err: any) {
          console.error(`[AUTOSHIELD] Error updating threat ${threat.id} (HEALING):`, err.message || JSON.stringify(err));
        }

        broadcast({ type: 'THREAT_UPDATE', threat });

        // Step 8: Dashboard Visualization (Final State & Reconfiguration)
        setTimeout(async () => {
          console.log(`[AUTOSHIELD] Step 8: Dashboard Visualization for ${threat.id}...`);
          threat.currentStep = 8;
          broadcast({ type: 'SYSTEM_STEP', step: 8, ip: threat.ip });
          threat.status = 'RECOVERED';
          
          let finalAction = '';
          if (threat.severity === 'HIGH') {
            finalAction = ` | [RESTORE] Clean state restored. System reconfigured with new firewall rules.`;
            // Add a reconfiguration log
            const configLog: Log = {
              id: `C-${Math.random().toString(36).substr(2, 5).toUpperCase()}`,
              timestamp: new Date(),
              ip: 'SYSTEM',
              event: 'RECONFIGURE',
              status: 'SUCCESS',
              details: `Auto-reconfiguration complete. Firewall rules updated to block ${threat.ip} permanently.`
            };
            logs = [configLog, ...logs].slice(0, 50);
            broadcast({ type: 'NEW_LOG', log: configLog });
          } else {
            finalAction = ` | [CLEAN] Threat neutralized. System state verified.`;
          }
          
          threat.actionTaken = `${threat.actionTaken}${finalAction}`;
          
          try {
            await supabase.from('threats').update({ 
              status: threat.status, 
              action_taken: threat.actionTaken 
            }).eq('id', threat.id);
          } catch (err: any) {
            console.error(`[AUTOSHIELD] Error updating threat ${threat.id} (RECOVERED):`, err.message || JSON.stringify(err));
          }

          broadcast({ type: 'THREAT_UPDATE', threat });
        }, 1500);
      }, 1500);
    }, responseDelay);
  }

  // Log Ingestion Pipeline
  async function generateLog() {
    console.log('[AUTOSHIELD] Generating log...');
    // Step 1: Attack Simulation
    broadcast({ type: 'SYSTEM_STEP', step: 1 });
    
    const isAttack = Math.random() > 0.6; // Increased attack frequency
    const ip = IPS[Math.floor(Math.random() * IPS.length)];
    const attack = ATTACKS[Math.floor(Math.random() * ATTACKS.length)];
    
    // Step 2: Log Generation
    broadcast({ type: 'SYSTEM_STEP', step: 2 });

    const newLog: Log = {
      id: `L-${Math.random().toString(36).substr(2, 5).toUpperCase()}`,
      timestamp: new Date(),
      ip,
      event: isAttack ? attack.event : 'USER_LOGIN',
      status: isAttack ? 'FAILED' : 'SUCCESS',
      details: isAttack ? (attack.event === 'HONEYPOT_HIT' ? `CRITICAL: Unauthorized access to deception asset by ${ip}` : `Suspicious behavior detected from ${ip}`) : 'Normal activity'
    };

    // Step 3: Monitoring (Save & Broadcast)
    broadcast({ type: 'SYSTEM_STEP', step: 3 });
    try {
      if (supabaseUrl && supabaseKey) {
        const { error } = await supabase.from('logs').insert([newLog]);
        if (error) throw error;
      }
    } catch (err: any) {
      console.error('[AUTOSHIELD] Error inserting log:', err.message || JSON.stringify(err));
    }

    logs = [newLog, ...logs].slice(0, 50);
    broadcast({ type: 'NEW_LOG', log: newLog });

    // Step 4: Detection
    if (isAttack) {
      broadcast({ type: 'SYSTEM_STEP', step: 4 });
      const recentFailures = logs.filter(l => l.ip === ip && l.status === 'FAILED').length;
      
      // Honeypot hits trigger detection immediately (recentFailures >= 1)
      const threshold = attack.asset.includes('Honeypot') ? 1 : 2; // Reduced threshold

      if (recentFailures >= threshold) {
        handleThreatDetection(ip, attack);
      } else {
        // Attack detected but below threshold
        setTimeout(() => {
          broadcast({ type: 'SYSTEM_STEP', step: 5 });
          setTimeout(() => {
            broadcast({ type: 'SYSTEM_STEP', step: 6 });
            setTimeout(() => {
              broadcast({ type: 'SYSTEM_STEP', step: 7 });
              setTimeout(() => {
                broadcast({ type: 'SYSTEM_STEP', step: 8 });
              }, 200);
            }, 200);
          }, 200);
        }, 200);
      }
    } else {
      // Normal flow: complete the pipeline with "Safe" status
      setTimeout(() => {
        broadcast({ type: 'SYSTEM_STEP', step: 4 }); // Detection: No Anomaly
        setTimeout(() => {
          broadcast({ type: 'SYSTEM_STEP', step: 5 }); // Scoring: Zero Risk
          setTimeout(() => {
            broadcast({ type: 'SYSTEM_STEP', step: 6 }); // Response: No Action
            setTimeout(() => {
              broadcast({ type: 'SYSTEM_STEP', step: 7 }); // Healing: System Healthy
              setTimeout(() => {
                broadcast({ type: 'SYSTEM_STEP', step: 8 }); // Visualization: Dashboard Updated
              }, 500);
            }, 500);
          }, 500);
        }, 500);
      }, 500);
    }
  }

  // --- REAL-TIME MONITORING MIDDLEWARE ---

  async function logRequest(req: express.Request, res: express.Response, eventType: string, status: 'SUCCESS' | 'FAILED' | 'SUSPICIOUS', details: string, attack?: any) {
    if (!isSimulationRunning) return;

    const ip = (req.headers['x-forwarded-for'] as string || req.socket.remoteAddress || 'unknown').split(',')[0].trim();
    
    const newLog: Log = {
      id: `L-${Math.random().toString(36).substr(2, 5).toUpperCase()}`,
      timestamp: new Date(),
      ip,
      event: eventType,
      status,
      details
    };

    // Step 1-3: Monitoring
    broadcast({ type: 'SYSTEM_STEP', step: 1, ip });
    setTimeout(() => broadcast({ type: 'SYSTEM_STEP', step: 2, ip }), 200);
    setTimeout(() => broadcast({ type: 'SYSTEM_STEP', step: 3, ip }), 400);

    try {
      if (supabaseUrl && supabaseKey) {
        await supabase.from('logs').insert([newLog]);
      }
    } catch (err: any) {
      console.error('[AUTOSHIELD] Error inserting log:', err.message || JSON.stringify(err));
    }

    logs = [newLog, ...logs].slice(0, 50);
    broadcast({ type: 'NEW_LOG', log: newLog });

    if (status !== 'SUCCESS' || attack) {
      broadcast({ type: 'SYSTEM_STEP', step: 4, ip });
      const recentFailures = logs.filter(l => l.ip === ip && l.status === 'FAILED').length;
      const threshold = (attack?.asset?.includes('Honeypot') || status === 'SUSPICIOUS') ? 1 : 3;

      if (recentFailures >= threshold || attack) {
        handleThreatDetection(ip, attack || { type: 'Anomalous Request', asset: 'Web Gateway', level: 'MEDIUM', event: eventType });
      } else {
        // Pipeline completion for minor issues
        setTimeout(() => {
          broadcast({ type: 'SYSTEM_STEP', step: 5, ip });
          setTimeout(() => {
            broadcast({ type: 'SYSTEM_STEP', step: 6, ip });
            setTimeout(() => {
              broadcast({ type: 'SYSTEM_STEP', step: 7, ip });
              setTimeout(() => {
                broadcast({ type: 'SYSTEM_STEP', step: 8, ip });
              }, 300);
            }, 300);
          }, 300);
        }, 300);
      }
    } else {
      // Pipeline completion for normal traffic
      setTimeout(() => {
        broadcast({ type: 'SYSTEM_STEP', step: 4, ip });
        setTimeout(() => {
          broadcast({ type: 'SYSTEM_STEP', step: 5, ip });
          setTimeout(() => {
            broadcast({ type: 'SYSTEM_STEP', step: 6, ip });
            setTimeout(() => {
              broadcast({ type: 'SYSTEM_STEP', step: 7, ip });
              setTimeout(() => {
                broadcast({ type: 'SYSTEM_STEP', step: 8, ip });
              }, 300);
            }, 300);
          }, 300);
        }, 300);
      }, 300);
    }
  }

  const honeypotPaths = ['/admin', '/wp-admin', '/.env', '/config.php', '/api/v1/debug'];

  app.use((req, res, next) => {
    const start = Date.now();
    
    // Check Honeypot first
    if (honeypotPaths.includes(req.path)) {
      const attack = { type: 'Reconnaissance', asset: 'Honeypot Server (Deception)', level: 'HIGH', event: 'HONEYPOT_HIT' };
      logRequest(req, res, 'HONEYPOT_HIT', 'SUSPICIOUS', `CRITICAL: Unauthorized access to deception endpoint ${req.path}`, attack);
      return res.status(404).send('Not Found');
    }

    res.on('finish', () => {
      const duration = Date.now() - start;
      const status = res.statusCode >= 400 ? 'FAILED' : 'SUCCESS';
      const eventType = req.method + ' ' + req.path;
      const details = `${req.method} ${req.path} returned ${res.statusCode} in ${duration}ms`;
      
      // Don't log static assets or internal vite requests to keep it clean
      if (!req.path.includes('.') && !req.path.startsWith('/@') && !req.path.startsWith('/node_modules')) {
        logRequest(req, res, eventType, status, details);
      }
    });
    
    next();
  });

  async function handleThreatDetection(ip: string, attack: any) {
    // Step 5: Threat Scoring
    broadcast({ type: 'SYSTEM_STEP', step: 5, ip });
    
    const THREAT_WINDOW_MS = 60000;
    const existing = threats.find(t => 
      t.ip === ip && 
      t.type === attack.type && 
      (t.status !== 'RECOVERED' || (Date.now() - new Date(t.timestamp).getTime() < THREAT_WINDOW_MS))
    );

    if (existing) {
      existing.hitCount = (existing.hitCount || 1) + 1;
      existing.currentStep = 5;
      try {
        await supabase.from('threats').update({ hit_count: existing.hitCount }).eq('id', existing.id);
      } catch (e) {}
      broadcast({ type: 'THREAT_UPDATE', threat: existing });
      automatedResponse(existing);
      return;
    }

    const ipLogs = logs.filter(l => l.ip === ip);
    const recentFailures = ipLogs.filter(l => l.status === 'FAILED').length;
    
    // Smart Categorization
    let detectedType = attack.type;
    let detectedAsset = attack.asset;
    let detectedLevel = attack.level;

    if (detectedType === 'Anomalous Request') {
      const uniqueEvents = new Set(ipLogs.map(l => l.event)).size;
      const totalRequests = ipLogs.length;
      
      if (recentFailures > 10) {
        detectedType = 'DDoS / Resource Exhaustion';
        detectedLevel = 'HIGH';
      } else if (uniqueEvents > 5 && recentFailures > 5) {
        detectedType = 'Directory Brute Force / Recon';
        detectedLevel = 'MEDIUM';
      } else if (ipLogs.some(l => l.details.includes('500'))) {
        detectedType = 'Exploitation Attempt';
        detectedLevel = 'MEDIUM';
      }
    }

    const aiResult = aiPrioritize(ip, recentFailures, detectedType, detectedLevel, detectedAsset);

    const newThreat: Threat = {
      id: `T-${Math.random().toString(36).substr(2, 4).toUpperCase()}`,
      ip,
      type: detectedType,
      affectedAsset: detectedAsset,
      severity: aiResult.severity,
      confidence: aiResult.confidence,
      status: 'DETECTED',
      timestamp: new Date(),
      aiExplanation: aiResult.explanation,
      currentStep: 5,
      hitCount: 1
    };

    try {
      if (supabaseUrl && supabaseKey) {
        await supabase.from('threats').insert([{
          id: newThreat.id,
          ip: newThreat.ip,
          type: newThreat.type,
          affected_asset: newThreat.affectedAsset,
          severity: newThreat.severity,
          confidence: newThreat.confidence,
          status: newThreat.status,
          timestamp: newThreat.timestamp,
          ai_explanation: newThreat.aiExplanation
        }]);
      }
    } catch (err: any) {
      console.error('[AUTOSHIELD] Error inserting threat:', err.message || JSON.stringify(err));
    }

    threats = [newThreat, ...threats];
    broadcast({ type: 'NEW_THREAT', threat: newThreat });
    automatedResponse(newThreat);
  }

  // --- VITE MIDDLEWARE ---

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, 'dist')));
    app.get('*', (req, res) => {
      res.sendFile(path.join(__dirname, 'dist', 'index.html'));
    });
  }

  server.listen(3000, '0.0.0.0', () => {
    console.log('AutoShield Backend running on http://localhost:3000');
  });
}

startServer();
