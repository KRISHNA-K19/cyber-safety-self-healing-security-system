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
const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_ANON_KEY;

if (!supabaseUrl || !supabaseKey) {
  console.warn('[AUTOSHIELD] Supabase credentials missing in backend. Check .env.');
}

const supabase = createClient(supabaseUrl || '', supabaseKey || '');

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
    wss.clients.forEach((client) => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(data));
      }
    });
  }

  wss.on('connection', (ws) => {
    ws.send(JSON.stringify({ type: 'INIT', isSimulationRunning, logs, threats }));
    
    ws.on('message', (message) => {
      const data = JSON.parse(message.toString());
      if (data.type === 'START_SIMULATION') {
        startSimulation();
      } else if (data.type === 'STOP_SIMULATION') {
        stopSimulation();
      }
    });
  });

  function startSimulation() {
    if (isSimulationRunning) return;
    isSimulationRunning = true;
    broadcast({ type: 'SIMULATION_STATUS', running: true });
    
    simulationInterval = setInterval(() => {
      generateLog();
    }, 3000);
    console.log('[AUTOSHIELD] Simulation started');
  }

  function stopSimulation() {
    isSimulationRunning = false;
    if (simulationInterval) {
      clearInterval(simulationInterval);
      simulationInterval = null;
    }
    broadcast({ type: 'SIMULATION_STATUS', running: false });
    console.log('[AUTOSHIELD] Simulation stopped');
  }

  // AI Prioritization Model (Simulated scikit-learn)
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

  // Automated Response (Enhanced Isolation & Regeneration)
  async function automatedResponse(threat: Threat) {
    console.log(`[AUTOSHIELD] Step 6: Automated Response for ${threat.id} (Type: ${threat.type}, Severity: ${threat.severity})...`);
    threat.currentStep = 6;
    broadcast({ type: 'SYSTEM_STEP', step: 6 });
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
    const responseDelay = threat.affectedAsset.includes('Honeypot') ? 500 : 3000;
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
        broadcast({ type: 'SYSTEM_STEP', step: 7 });
        
        let healingAction = '';
        if (threat.severity === 'HIGH') {
          healingAction = ` | [RESTART] Rebooting ${threat.affectedAsset} to clear memory hooks...`;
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

        // Step 8: Dashboard Visualization (Final State)
        setTimeout(async () => {
          console.log(`[AUTOSHIELD] Step 8: Dashboard Visualization for ${threat.id}...`);
          threat.currentStep = 8;
          broadcast({ type: 'SYSTEM_STEP', step: 8 });
          threat.status = 'RECOVERED';
          
          let finalAction = '';
          if (threat.severity === 'HIGH') {
            finalAction = ` | [REGENERATE] System state restored from gold image. Integrity verified.`;
          } else {
            finalAction = ` | [CLEARED] Normal operations resumed. Monitoring active.`;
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
        }, 5000);
      }, 4000);
    }, responseDelay);
  }

  // Log Ingestion Pipeline
  async function generateLog() {
    // Step 1: Attack Simulation
    broadcast({ type: 'SYSTEM_STEP', step: 1 });
    
    const isAttack = Math.random() > 0.8;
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
      const threshold = attack.asset.includes('Honeypot') ? 1 : 3;

      if (recentFailures >= threshold) {
        const THREAT_WINDOW_MS = 60000; // 1 minute window for grouping
        const existing = threats.find(t => 
          t.ip === ip && 
          t.type === attack.type && 
          (t.status !== 'RECOVERED' || (Date.now() - new Date(t.timestamp).getTime() < THREAT_WINDOW_MS))
        );

        if (existing) {
          existing.hitCount = (existing.hitCount || 1) + 1;
          // Update Supabase if possible (ignoring errors if column missing)
          try {
            await supabase.from('threats').update({ hit_count: existing.hitCount }).eq('id', existing.id);
          } catch (e) {}
          
          broadcast({ type: 'THREAT_UPDATE', threat: existing });
          return;
        }

        console.log(`[AUTOSHIELD] Step 4: Anomaly Detected for ${ip} (${attack.type})`);
          
          // Step 5: Threat Scoring
          broadcast({ type: 'SYSTEM_STEP', step: 5 });
          const aiResult = aiPrioritize(ip, recentFailures, attack.type, attack.level, attack.asset);
          console.log(`[AUTOSHIELD] Step 5: Threat Scoring for ${ip} - Severity: ${aiResult.severity}`);

          const newThreat: Threat = {
            id: `T-${Math.random().toString(36).substr(2, 4).toUpperCase()}`,
            ip,
            type: attack.type,
            affectedAsset: attack.asset,
            severity: aiResult.severity,
            confidence: aiResult.confidence,
            status: 'DETECTED',
            timestamp: new Date(),
            aiExplanation: aiResult.explanation,
            currentStep: 5,
            hitCount: 1
          };

          // Save to Supabase
          try {
            if (supabaseUrl && supabaseKey) {
              const { error } = await supabase.from('threats').insert([{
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
              if (error) throw error;
            }
          } catch (err: any) {
            console.error('[AUTOSHIELD] Error inserting threat:', err.message || JSON.stringify(err));
          }

          threats = [newThreat, ...threats];
          broadcast({ type: 'NEW_THREAT', threat: newThreat });

          // Step 6: Automated Response
          automatedResponse(newThreat);
      }
    }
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
