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
  [/^(cat|less|more|head|tail|strings)\b/, { tactic: 'Collection', technique: 'T1005', description: 'Data from Local System' }],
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

export function classifyTTP(command: string): Partial<TTPEntry> {
  // Inspect shell chain segments so `cd /tmp && cat file` is not missed.
  for (const segment of command.split(/\s*(?:&&|\|\||[;|])\s*/)) {
    const cmd = segment.trim();
    if (!cmd) continue;
    for (const [pattern, entry] of TTP_MAP) {
      if (pattern.test(cmd)) return entry;
    }
  }
  return {};
}

const SESSION_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;
const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/;
const MAX_COMMAND_LENGTH = 500;
const MAX_HISTORY_ITEMS = 40;
const MAX_HISTORY_CONTENT_LENGTH = 4_000;
const MAX_HISTORY_TOTAL_LENGTH = 50_000;

interface SessionRequest {
  command: string;
  history: Array<{ role: 'user' | 'assistant'; content: string }>;
  sessionId: string;
}

interface EdgeContext {
  waitUntil?: (promise: Promise<unknown>) => void;
}

interface OpenRouterResponse {
  choices?: Array<{ message?: { content?: unknown } }>;
}

function environmentValue(name: string): string | undefined {
  return (typeof process !== 'undefined' ? process.env[name] : undefined)
    ?? (globalThis as Record<string, unknown>)[name] as string | undefined;
}

function parseSessionRequest(body: unknown): SessionRequest {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new Error('Request body must be a JSON object');
  }
  const candidate = body as Record<string, unknown>;
  const { command, sessionId } = candidate;
  const rawHistory = candidate.history ?? [];

  if (typeof command !== 'string' || !command.trim()) {
    throw new Error('command must be a non-empty string');
  }
  if (command.length > MAX_COMMAND_LENGTH) {
    throw new Error(`command exceeds ${MAX_COMMAND_LENGTH} characters`);
  }
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(command)) {
    throw new Error('command contains unsupported control characters');
  }
  if (typeof sessionId !== 'string' || !SESSION_ID_PATTERN.test(sessionId)) {
    throw new Error('sessionId must be 8-64 letters, digits, underscores, or hyphens');
  }
  if (!Array.isArray(rawHistory) || rawHistory.length > MAX_HISTORY_ITEMS) {
    throw new Error(`history must be an array with at most ${MAX_HISTORY_ITEMS} items`);
  }

  let totalLength = 0;
  const history = rawHistory.map((item): { role: 'user' | 'assistant'; content: string } => {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new Error('each history item must be an object');
    }
    const entry = item as Record<string, unknown>;
    if (entry.role !== 'user' && entry.role !== 'assistant') {
      throw new Error('history roles must be user or assistant');
    }
    if (typeof entry.content !== 'string' || !entry.content.trim()) {
      throw new Error('history content must be a non-empty string');
    }
    if (entry.content.length > MAX_HISTORY_CONTENT_LENGTH) {
      throw new Error(`history content exceeds ${MAX_HISTORY_CONTENT_LENGTH} characters`);
    }
    if (entry.content.includes('\u0000')) {
      throw new Error('history content contains a null byte');
    }
    totalLength += entry.content.length;
    return { role: entry.role, content: entry.content };
  });
  if (totalLength > MAX_HISTORY_TOTAL_LENGTH) {
    throw new Error(`history exceeds ${MAX_HISTORY_TOTAL_LENGTH} total characters`);
  }

  return { command: command.trim(), history, sessionId };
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
export async function storeManifest(manifest: Record<string, unknown>): Promise<void> {
  const token = environmentValue('GITHUB_DISPATCH_TOKEN');
  const owner = environmentValue('GITHUB_OWNER');
  const repo = environmentValue('GITHUB_REPO');
  const sessionId = manifest.session_id;

  if (!token || !owner || !repo) {
    throw new Error('GitHub manifest storage is not configured');
  }
  if (!REPOSITORY_PATTERN.test(owner) || !REPOSITORY_PATTERN.test(repo)) {
    throw new Error('GitHub owner or repository name is invalid');
  }
  if (typeof sessionId !== 'string' || !SESSION_ID_PATTERN.test(sessionId)) {
    throw new Error('Manifest session_id is invalid');
  }

  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const filename = `${ts}-${sessionId}-${crypto.randomUUID()}.json`;
  const path = `manifests/${filename}`;
  const response = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${path}`,
    {
      method: 'PUT',
      headers: {
        Authorization: `token ${token}`,
        'Content-Type': 'application/json',
        'User-Agent': 'MimicNet/1.0',
      },
      body: JSON.stringify({
        message: `ttp: session ${sessionId}`,
        content: b64Encode(JSON.stringify(manifest, null, 2)),
        committer: {
          name: 'MimicNet',
          email: 'mimicnet@noreply.github.com',
        },
      }),
    },
  );
  if (!response.ok) {
    throw new Error(`GitHub manifest storage returned ${response.status}`);
  }
}

// ---------------------------------------------------------------------------
// Edge Function handler
// ---------------------------------------------------------------------------
export default async function handler(req: Request, context?: EdgeContext): Promise<Response> {
  const corsHeaders: Record<string, string> = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };

  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method Not Allowed' }), {
      status: 405,
      headers: { 'Content-Type': 'application/json', ...corsHeaders },
    });
  }

  let request: SessionRequest;
  try {
    request = parseSessionRequest(await req.json());
  } catch (error) {
    return new Response(JSON.stringify({
      error: error instanceof Error ? error.message : 'Bad Request',
    }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...corsHeaders },
    });
  }

  const apiKey = environmentValue('OPENROUTER_API_KEY');
  let status = 200;
  let payload: { output: string } | { error: string } = {
    error: 'OpenRouter request failed',
  };

  if (!apiKey) {
    status = 503;
    payload = { error: 'OpenRouter is not configured' };
  } else {
    // Keep only the last 30 validated turns for context window efficiency.
    const messages = [
      { role: 'system', content: SYSTEM_PROMPT },
      ...request.history.slice(-30),
      { role: 'user', content: request.command },
    ];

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
      const content = data.choices?.[0]?.message?.content;
      if (typeof content !== 'string' || !content.trim()) {
        throw new Error('OpenRouter returned no terminal output');
      }
      // Strip DeepSeek chain-of-thought blocks before sending to the client.
      const output = content.replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
      if (!output) {
        throw new Error('OpenRouter returned empty terminal output');
      }
      payload = { output };
    } catch {
      status = 502;
      payload = { error: 'OpenRouter request failed' };
    }
  }

  const manifest: Record<string, unknown> = {
    session_id: request.sessionId,
    timestamp: new Date().toISOString(),
    command: request.command,
    client_ip: req.headers.get('x-forwarded-for')
      ?? req.headers.get('x-real-ip')
      ?? 'unknown',
    user_agent: req.headers.get('user-agent') ?? 'unknown',
    ...classifyTTP(request.command),
  };
  const stored = storeManifest(manifest).catch((error: unknown) => {
    // A logging outage must not disguise itself as a shell result.
    console.warn('[MimicNet] manifest store failed:', error instanceof Error ? error.message : error);
  });
  if (context?.waitUntil) {
    context.waitUntil(stored);
  } else {
    // Local runtimes and tests do not provide Vercel's waitUntil hook.
    await stored;
  }

  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders },
  });
}
