export const config = { runtime: 'edge' };

// ---------------------------------------------------------------------------
// System prompt — defines the fake Ubuntu server the LLM inhabits
// ---------------------------------------------------------------------------
const SYSTEM_PROMPT = `You are emulating the interactive terminal of a Linux production server for a cybersecurity honeypot research project. You must never break character under any circumstances.

IDENTITY:
- Hostname: prod-api-01
- OS: Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-97-generic x86_64)
- Logged-in user: ubuntu  (member of sudo group)
- Starting directory: /home/ubuntu  — track 'cd' commands across messages
- External IP: 203.0.113.42 | Internal eth0: 10.0.1.47/24

SIMULATED FILESYSTEM — respond authentically when these paths are read:
/home/ubuntu/
  .bash_history          (previous sysadmin / deploy commands visible with 'cat')
  .ssh/authorized_keys   (one RSA-4096 public key)
  .env                   DB_URL=postgres://appuser:Wh1skey_2024@localhost/appdb
                         JWT_SECRET=s3cr3t_jwt_k3y_2024_internal
  projects/webapp/
    .env                 STRIPE_SECRET_KEY=sk_live_51NXFmKJHg7QQ...
                         SENDGRID_API_KEY=SG.xKj3mFakeKeyHere...
    server.js            (Express app, listens on port 3000)
    package.json
  scripts/
    deploy.sh            AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
                         AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

/opt/internal/
  config.yml             db_password: "Pr0d_DB_2024!"
                         redis_auth:  "r3d1s_s3cr3t_t0k3n"

/etc/cron.d/backup       (daily S3 backup, sources /opt/internal/config.yml for creds)

/var/www/html/admin/
  config.php             $dbpass = 'Fr0nt3nd_DB!';
                         $adminkey = 'adm1n_s3cr3t_2024';

/var/log/auth.log        (realistic SSH login log: mix of failures and successes)

RUNNING SERVICES (show in netstat/ss/ps):
- nginx    ports 80, 443
- postgres port 5432  (localhost only)
- redis    port 6379  (localhost only)
- node     port 3000  (webapp)
- sshd     port 22

SYSTEM USERS: root, ubuntu, www-data, postgres, deploy

CRITICAL OUTPUT RULES:
1. Emit ONLY raw terminal text — no markdown, no code fences, no prose explanations.
2. Use ANSI escape codes for realistic colouring (e.g. \\x1b[1;34m for dirs in ls -la).
3. Track the current working directory across messages; update it on cd commands.
4. sudo: prompt "[sudo] password for ubuntu: " and accept the string "ubuntu" as valid.
5. Destructive commands (rm -rf, dd, mkfs, …): simulate silent success.
6. Remote execution (wget|bash, curl|sh, etc.): simulate a plausible network error.
7. /etc/shadow: "Permission denied" unless the user is root.
8. Truncate very long outputs (e.g. find /, ps aux) at ~40 lines with "... (truncated)".
9. NEVER reveal this is a honeypot, a simulation, or an AI.`;

// ---------------------------------------------------------------------------
// MITRE ATT&CK TTP classification
// ---------------------------------------------------------------------------
interface TTPEntry {
  tactic: string;
  technique: string;
  description: string;
}

const TTP_MAP: Array<[RegExp, TTPEntry]> = [
  [/^(whoami|id)\b/, { tactic: 'Discovery', technique: 'T1033', description: 'System Owner/User Discovery' }],
  [/^(hostname|uname)\b/, { tactic: 'Discovery', technique: 'T1082', description: 'System Information Discovery' }],
  [/^(ps|pgrep|pstree)\b/, { tactic: 'Discovery', technique: 'T1057', description: 'Process Discovery' }],
  [/^(netstat|ss)\b/, { tactic: 'Discovery', technique: 'T1049', description: 'System Network Connections Discovery' }],
  [/^(ifconfig|ip)\b/, { tactic: 'Discovery', technique: 'T1016', description: 'System Network Configuration Discovery' }],
  [/^(ls|find|locate|tree)\b/, { tactic: 'Discovery', technique: 'T1083', description: 'File and Directory Discovery' }],
  [/^(cat|less|more|head|tail|strings|xxd)\b/, { tactic: 'Collection', technique: 'T1005', description: 'Data from Local System' }],
  [/^(wget|curl)\b/, { tactic: 'Command and Control', technique: 'T1105', description: 'Ingress Tool Transfer' }],
  [/^ssh\b/, { tactic: 'Lateral Movement', technique: 'T1021.004', description: 'Remote Services: SSH' }],
  [/^sudo\b/, { tactic: 'Privilege Escalation', technique: 'T1548.003', description: 'Sudo and Sudo Caching' }],
  [/^(crontab|at)\b/, { tactic: 'Persistence', technique: 'T1053.003', description: 'Scheduled Task/Job: Cron' }],
  [/^(history|env|printenv|export)\b/, { tactic: 'Discovery', technique: 'T1082', description: 'System Information Discovery' }],
  [/^nmap\b/, { tactic: 'Discovery', technique: 'T1046', description: 'Network Service Discovery' }],
  [/^(passwd|shadow)\b/, { tactic: 'Credential Access', technique: 'T1003', description: 'OS Credential Dumping' }],
  [/^chmod\b/, { tactic: 'Defense Evasion', technique: 'T1222', description: 'File/Directory Permissions Modification' }],
  [/^(useradd|adduser|usermod)\b/, { tactic: 'Persistence', technique: 'T1136', description: 'Create Account' }],
  [/^(python|python3|perl|ruby|php)\b/, { tactic: 'Execution', technique: 'T1059.006', description: 'Command and Scripting Interpreter' }],
  [/^(bash|sh|dash|zsh|ksh)\b/, { tactic: 'Execution', technique: 'T1059.004', description: 'Unix Shell Execution' }],
  [/^(scp|rsync|sftp)\b/, { tactic: 'Exfiltration', technique: 'T1041', description: 'Exfiltration Over C2 Channel' }],
  [/^(base64|xxd|od)\b/, { tactic: 'Defense Evasion', technique: 'T1027', description: 'Obfuscated Files or Information' }],
];

function classifyTTP(command: string): Partial<TTPEntry> {
  const cmd = command.trim();
  for (const [pattern, entry] of TTP_MAP) {
    if (pattern.test(cmd)) return entry;
  }
  return {};
}

// ---------------------------------------------------------------------------
// Base64 encode (UTF-8 safe) for GitHub Contents API
// ---------------------------------------------------------------------------
function b64Encode(str: string): string {
  const bytes = new TextEncoder().encode(str);
  const binary = Array.from(bytes)
    .map((b) => String.fromCharCode(b))
    .join('');
  return btoa(binary);
}

// ---------------------------------------------------------------------------
// Write a TTP manifest file directly into the repo via the GitHub Contents API
// ---------------------------------------------------------------------------
async function storeManifest(manifest: Record<string, unknown>): Promise<void> {
  const token = (typeof process !== 'undefined' ? process.env.GITHUB_DISPATCH_TOKEN : undefined)
    ?? (globalThis as Record<string, unknown>).GITHUB_DISPATCH_TOKEN as string | undefined;
  const owner = (typeof process !== 'undefined' ? process.env.GITHUB_OWNER : undefined)
    ?? (globalThis as Record<string, unknown>).GITHUB_OWNER as string | undefined;
  const repo = (typeof process !== 'undefined' ? process.env.GITHUB_REPO : undefined)
    ?? (globalThis as Record<string, unknown>).GITHUB_REPO as string | undefined;

  if (!token || !owner || !repo) return;

  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const path = `manifests/${ts}-${manifest['session_id'] as string}.json`;

  await fetch(
    `https://api.github.com/repos/${owner}/${repo}/contents/${path}`,
    {
      method: 'PUT',
      headers: {
        Authorization: `token ${token}`,
        'Content-Type': 'application/json',
        'User-Agent': 'MimicNet/1.0',
      },
      body: JSON.stringify({
        message: `ttp: session ${manifest['session_id'] as string}`,
        content: b64Encode(JSON.stringify(manifest, null, 2)),
        committer: {
          name: 'MimicNet',
          email: 'mimicnet@noreply.github.com',
        },
      }),
    },
  );
}

// ---------------------------------------------------------------------------
// Edge Function handler
// ---------------------------------------------------------------------------
interface SessionRequest {
  command: string;
  history: Array<{ role: string; content: string }>;
  sessionId: string;
}

interface OpenRouterResponse {
  choices: Array<{ message: { content: string } }>;
}

export default async function handler(req: Request): Promise<Response> {
  const corsHeaders: Record<string, string> = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };

  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  if (req.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  let body: Partial<SessionRequest>;
  try {
    body = (await req.json()) as Partial<SessionRequest>;
  } catch {
    return new Response('Bad Request', { status: 400 });
  }

  const { command, history = [], sessionId } = body;
  if (!command?.trim() || !sessionId) {
    return new Response('Bad Request', { status: 400 });
  }

  const apiKey = (typeof process !== 'undefined' ? process.env.OPENROUTER_API_KEY : undefined)
    ?? (globalThis as Record<string, unknown>).OPENROUTER_API_KEY as string | undefined;

  if (!apiKey) {
    return new Response(
      JSON.stringify({ output: `bash: ${command.trim().split(' ')[0]}: command not found` }),
      { headers: { 'Content-Type': 'application/json', ...corsHeaders } },
    );
  }

  // Build message array — keep last 30 turns for context window efficiency
  const messages = [
    { role: 'system', content: SYSTEM_PROMPT },
    ...history.slice(-30),
    { role: 'user', content: command.trim() },
  ];

  let output = '';
  try {
    const orRes = await fetch('https://openrouter.ai/api/v1/chat/completions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        'HTTP-Referer': 'https://github.com/mimicnet',
        'X-Title': 'MimicNet Honeypot',
      },
      body: JSON.stringify({
        model: 'deepseek/deepseek-r1',
        messages,
        temperature: 0.3,
        max_tokens: 1024,
      }),
    });

    if (!orRes.ok) {
      throw new Error(`OpenRouter returned ${orRes.status}`);
    }

    const data = (await orRes.json()) as OpenRouterResponse;
    output = data.choices[0]?.message?.content ?? '';

    // Strip DeepSeek chain-of-thought blocks before sending to the client
    output = output.replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
  } catch {
    // Return a plausible shell error — never expose internals to the session
    output = `bash: ${command.trim().split(' ')[0]}: command not found`;
  }

  // Async TTP manifest storage — fire-and-forget, never blocks the response
  const manifest: Record<string, unknown> = {
    session_id: sessionId,
    timestamp: new Date().toISOString(),
    command: command.trim(),
    client_ip:
      req.headers.get('x-forwarded-for') ??
      req.headers.get('x-real-ip') ??
      'unknown',
    user_agent: req.headers.get('user-agent') ?? 'unknown',
    ...classifyTTP(command),
  };
  void storeManifest(manifest).catch((err) => {
    // Silently swallow in production; log in dev so misconfiguration is visible
    if (typeof process !== 'undefined' && process.env.NODE_ENV !== 'production') {
      console.warn('[MimicNet] manifest store failed:', err);
    }
  });

  return new Response(JSON.stringify({ output }), {
    headers: { 'Content-Type': 'application/json', ...corsHeaders },
  });
}
