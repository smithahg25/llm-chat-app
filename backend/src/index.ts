import 'dotenv/config';
import jwt from 'jsonwebtoken';
import express from 'express';
import cors from 'cors';
import { PrismaClient } from '@prisma/client';
import { PrismaBetterSqlite3 } from '@prisma/adapter-better-sqlite3';
import rateLimit from 'express-rate-limit';
import { v4 as uuidv4 } from 'uuid';
import { InstrumentLLM, ingester } from './sdk/llm';
import { logger } from './logger';
import { aiServiceClient } from './services/aiClient';
import { createAnalysisRouter } from './routes/analysis';
import { createRagChatHandler, createRagRouter } from './routes/rag';
import { createRiskRouter } from './routes/risk';
import { createRemediationRouter } from './routes/remediation';
import { DashboardService } from './services/dashboardService';
import { ReportService } from './services/reportService';
import { createDashboardRouter } from './routes/dashboard';
import { createReportsRouter } from './routes/reports';
import { createWorkflowRouter } from './routes/workflow';
import { seedDatabase } from './seedDatabase';
import {
  DocumentParser,
  IntelligentChunker,
  getEmbeddingProvider,
  ProductionRAGPipeline,
  RAGEvaluationEngine,
  DocumentFileType
} from './rag';




const REQUIRED_ENV_VARS = ['DATABASE_URL', 'OPENAI_API_KEY', 'GEMINI_API_KEY'];
for (const envVar of REQUIRED_ENV_VARS) {
  if (!process.env[envVar]) {
    logger.fatal(`Missing required environment variable: ${envVar}`);
    process.exit(1);
  }
}

const app = express();
app.disable('x-powered-by');

const adapter = new PrismaBetterSqlite3({ url: process.env.DATABASE_URL as string });
const prisma = new PrismaClient({ adapter });

const allowedOrigins = (process.env.CORS_ORIGIN || 'http://localhost:5173,http://127.0.0.1:5173')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: (origin, callback) => {
      // Allow server-to-server / curl (no Origin header) or explicitly listed origins
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error('CORS origin not allowed'));
    },
    credentials: true,
  })
);
app.use(express.json({ limit: '2mb' }));

// Security headers middleware
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (req.path.startsWith('/auth') || req.path.startsWith('/api')) {
    res.setHeader('Cache-Control', 'no-store');
  }
  req.headers['x-correlation-id'] = req.headers['x-correlation-id'] || uuidv4();
  res.setHeader('x-correlation-id', req.headers['x-correlation-id']);
  next();
});

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Too many requests, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: { error: 'Too many authentication attempts, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const aiApiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 120,
  message: { error: 'Too many AI API requests, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

app.use('/chat', limiter);
app.use('/auth/login', authLimiter);
app.use('/api', aiApiLimiter);

app.get('/health', async (req, res) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    res.status(200).json({ 
      status: 'ok', 
      database: 'connected',
      uptime: process.uptime(),
      activeProviders: ['gemini', 'openai', 'anthropic', 'groq'],
      timestamp: new Date().toISOString() 
    });
  } catch (error) {
    res.status(503).json({ status: 'error', database: 'disconnected' });
  }
});

app.get('/health/ai', async (req, res) => {
  const diagnostic = await aiServiceClient.getStatus();
  if (diagnostic.reachable) {
    return res.status(200).json({
      status: 'ok',
      aiService: {
        reachable: true,
        service: diagnostic.data?.service,
        environment: diagnostic.data?.environment,
        timestamp: diagnostic.data?.timestamp,
      },
    });
  }

  return res.status(503).json({
    status: 'error',
    aiService: {
      reachable: false,
      code: diagnostic.code,
      error: diagnostic.error,
    },
  });
});

const IS_PROD = process.env.NODE_ENV === 'production';
const JWT_SECRET = process.env.JWT_SECRET || (IS_PROD ? '' : 'super-secret-jwt-key');
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || (IS_PROD ? '' : 'admin123');

if (IS_PROD && (!JWT_SECRET || JWT_SECRET === 'super-secret-jwt-key' || !ADMIN_PASSWORD || ADMIN_PASSWORD === 'admin123')) {
  logger.fatal('Insecure default JWT_SECRET or ADMIN_PASSWORD in production environment.');
  process.exit(1);
}

function getConfiguredUsers(): Record<string, string> {
  const users: Record<string, string> = {};
  if (ADMIN_USERNAME && ADMIN_PASSWORD) {
    users[ADMIN_USERNAME] = ADMIN_PASSWORD;
  }
  if (process.env.AUTH_USERS) {
    try {
      const parsed = JSON.parse(process.env.AUTH_USERS);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof k === 'string' && typeof v === 'string' && k.trim() && v) {
            users[k.trim()] = v;
          }
        }
      }
    } catch {
      logger.warn('Invalid AUTH_USERS JSON format; ignoring.');
    }
  }
  return users;
}

app.post('/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const users = getConfiguredUsers();
  if (
    typeof username === 'string' &&
    typeof password === 'string' &&
    Object.prototype.hasOwnProperty.call(users, username) &&
    users[username] === password
  ) {
    const token = jwt.sign({ username }, JWT_SECRET, { expiresIn: '24h' });
    res.json({ token, user: { username } });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

app.post('/auth/logout', (req, res) => {
  res.json({ success: true });
});

const authMiddleware = (req: any, res: any, next: any) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing token' });
  }
  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err: any) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Expired token' });
    }
    return res.status(401).json({ error: 'Invalid token' });
  }
};

app.get('/auth/me', authMiddleware, (req: any, res: any) => {
  res.json({ user: req.user });
});

app.use('/ingest', authMiddleware);
app.use('/chat', authMiddleware);
app.use('/conversations', authMiddleware);
app.use('/logs', authMiddleware);
app.use('/throughput', authMiddleware);
app.use('/findings', authMiddleware);
app.use('/audit-logs', authMiddleware);
app.use('/knowledge-docs', authMiddleware);
app.use('/api/analysis', authMiddleware, createAnalysisRouter());
app.use('/api/v2/rag', authMiddleware, createRagRouter());
app.post('/api/rag/chat', authMiddleware, createRagChatHandler());
const dashboardService = new DashboardService({
  findMany: () => prisma.securityFinding.findMany({ orderBy: { createdAt: 'desc' } }),
  findByIdOrFindingId: (id) =>
    prisma.securityFinding.findFirst({ where: { OR: [{ id }, { findingId: id }] } }),
  updateFinding: (id, data) => prisma.securityFinding.update({ where: { id }, data }),
});
const reportService = new ReportService(dashboardService);

app.use('/api/risk', authMiddleware, createRiskRouter());
app.use('/api/remediation', authMiddleware, createRemediationRouter());
app.use('/api/dashboard', authMiddleware, createDashboardRouter(dashboardService));
app.use('/api/reports', authMiddleware, createReportsRouter(reportService));
app.use(
  '/api/workflows',
  authMiddleware,
  createWorkflowRouter(undefined, {
    async logWorkflowExecution(entry) {
      let dbFindingId: string | null = null;
      if (entry.findingId) {
        const f = await prisma.securityFinding.findFirst({
          where: { OR: [{ id: entry.findingId }, { findingId: entry.findingId }] },
          select: { id: true },
        });
        dbFindingId = f?.id || null;
      }
      await prisma.auditLog.create({
        data: {
          findingId: dbFindingId,
          userId: entry.userId,
          action: `WORKFLOW_${entry.status}`,
          details: JSON.stringify({ workflowId: entry.workflowId, status: entry.status }),
        },
      });
    },
  })
);


app.post('/ingest', async (req, res) => {
  try {
    const { conversationId, provider, model, latency, promptTokens, completionTokens, totalTokens, status, error, requestPreview, responsePreview, timestamp, requestId, sessionId } = req.body;
    if (!provider || !model || latency === undefined) {
      res.status(400).json({ error: 'Missing required fields' });
      return;
    }
    const log = await prisma.inferenceLog.create({
      data: {
        conversationId, provider, model, latency, promptTokens, completionTokens, totalTokens,
        status, error: error ? String(error) : null, requestPreview, responsePreview,
        requestId, sessionId,
        timestamp: timestamp ? new Date(timestamp) : new Date()
      }
    });
    res.status(201).json(log);
  } catch (error) {
    logger.error({ error }, 'Error in /ingest');
    res.status(500).json({ error: 'Failed to ingest log' });
  }
});

app.post('/ingest/batch', async (req, res) => {
  try {
    const { logs } = req.body;
    if (!Array.isArray(logs)) {
      return res.status(400).json({ error: 'logs must be an array' });
    }

    const results = [];
    let hasError = false;
    for (const logPayload of logs) {
      try {
        const { conversationId, provider, model, latency, promptTokens, completionTokens, totalTokens, status, error, requestPreview, responsePreview, timestamp, requestId, sessionId } = logPayload;
        if (!provider || !model || latency === undefined) {
          results.push({ success: false, error: 'Missing required fields' });
          hasError = true;
          continue;
        }
        const created = await prisma.inferenceLog.create({
          data: {
            conversationId, provider, model, latency, promptTokens, completionTokens, totalTokens,
            status, error: error ? String(error) : null, requestPreview, responsePreview,
            requestId, sessionId,
            timestamp: timestamp ? new Date(timestamp) : new Date()
          }
        });
        results.push({ success: true, id: created.id });
      } catch (err: any) {
        results.push({ success: false, error: err.message });
        hasError = true;
      }
    }
    res.status(207).json({ summary: results, hasError });
  } catch (error) {
    logger.error({ error }, 'Error in /ingest/batch');
    res.status(500).json({ error: 'Failed to ingest batch' });
  }
});

app.get('/ingest/metrics', (req, res) => {
  res.json(ingester.getMetrics());
});

app.post('/chat', async (req, res) => {
  const { conversationId, content, provider = 'gemini', model } = req.body;
  const correlationId = req.headers['x-correlation-id'] as string;
  try {
    let cId = conversationId;
    if (!cId) {
      const newConv = await prisma.conversation.create({ data: { title: content.substring(0, 50) } });
      cId = newConv.id;
    }
    await prisma.message.create({ data: { conversationId: cId, role: 'user', content } });
    const messages = await prisma.message.findMany({ where: { conversationId: cId }, orderBy: { timestamp: 'asc' } });
    
    const abortController = new AbortController();
    req.on('close', () => abortController.abort());

    const aiResponse = await InstrumentLLM.generateChat({
      provider, model,
      messages: messages.map(m => ({ role: m.role, content: m.content })),
      conversationId: cId,
      correlationId,
      abortSignal: abortController.signal
    });
    
    const aiMsg = await prisma.message.create({
      data: { conversationId: cId, role: 'assistant', content: aiResponse.text }
    });
    res.json({ conversationId: cId, message: aiMsg });
  } catch (error: any) {
    logger.error({ error }, 'Chat error');
    res.status(500).json({ error: error.message || 'Chat generation failed' });
  }
});

app.post('/chat/stream', async (req, res) => {
  const { conversationId, content, provider = 'gemini', model } = req.body;
  const correlationId = req.headers['x-correlation-id'] as string;
  try {
    let cId = conversationId;
    if (!cId) {
      const newConv = await prisma.conversation.create({ data: { title: content.substring(0, 50) } });
      cId = newConv.id;
    }
    await prisma.message.create({ data: { conversationId: cId, role: 'user', content } });
    const messages = await prisma.message.findMany({ where: { conversationId: cId }, orderBy: { timestamp: 'asc' } });
    
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    
    res.write(`data: ${JSON.stringify({ type: 'init', conversationId: cId })}\n\n`);

    const abortController = new AbortController();
    req.on('close', () => abortController.abort());

    const aiResponse = await InstrumentLLM.generateChat({
      provider, model,
      messages: messages.map(m => ({ role: m.role, content: m.content })),
      conversationId: cId,
      correlationId,
      abortSignal: abortController.signal,
      onChunk: (chunk) => {
        res.write(`data: ${JSON.stringify({ type: 'chunk', content: chunk })}\n\n`);
      }
    });
    
    const aiMsg = await prisma.message.create({
      data: { conversationId: cId, role: 'assistant', content: aiResponse.text }
    });
    
    res.write(`data: ${JSON.stringify({ type: 'done', message: aiMsg })}\n\n`);
    res.end();
  } catch (error: any) {
    logger.error({ error }, 'Chat stream error');
    res.write(`data: ${JSON.stringify({ type: 'error', error: error.message || 'Stream generation failed' })}\n\n`);
    res.end();
  }
});

const paginate = (req: any) => {
  const page = parseInt(req.query.page as string) || 1;
  const pageSize = parseInt(req.query.pageSize as string) || 50;
  return { page: Math.max(1, page), pageSize: Math.max(1, pageSize), skip: (Math.max(1, page) - 1) * Math.max(1, pageSize), take: Math.max(1, pageSize) };
};

app.get('/conversations', async (req, res) => {
  if (!req.query.page) {
    const conversations = await prisma.conversation.findMany({ orderBy: { updatedAt: 'desc' } });
    return res.json(conversations);
  }
  const { page, pageSize, skip, take } = paginate(req);
  const total = await prisma.conversation.count();
  const data = await prisma.conversation.findMany({ orderBy: { updatedAt: 'desc' }, skip, take });
  res.json({ data, total, page, pageSize, totalPages: Math.ceil(total / pageSize) });
});

app.get('/conversations/search', async (req, res) => {
  const { q } = req.query;
  const term = String(q);
  const where = term ? {
    OR: [
      { title: { contains: term } },
      { messages: { some: { content: { contains: term } } } },
      { logs: { some: { provider: { contains: term } } } },
      { logs: { some: { model: { contains: term } } } }
    ]
  } : {};
  
  if (!req.query.page) {
    return res.json(await prisma.conversation.findMany({ where, orderBy: { updatedAt: 'desc' } }));
  }

  const { page, pageSize, skip, take } = paginate(req);
  const total = await prisma.conversation.count({ where });
  const data = await prisma.conversation.findMany({ where, orderBy: { updatedAt: 'desc' }, skip, take });
  res.json({ data, total, page, pageSize, totalPages: Math.ceil(total / pageSize) });
});

app.get('/conversations/:id/messages', async (req, res) => {
  const { id } = req.params;
  if (!req.query.page) {
    const messages = await prisma.message.findMany({ where: { conversationId: id }, orderBy: { timestamp: 'asc' } });
    return res.json(messages);
  }
  const { page, pageSize, skip, take } = paginate(req);
  const total = await prisma.message.count({ where: { conversationId: id } });
  const data = await prisma.message.findMany({ where: { conversationId: id }, orderBy: { timestamp: 'asc' }, skip, take });
  res.json({ data, total, page, pageSize, totalPages: Math.ceil(total / pageSize) });
});

app.delete('/conversations/:id', async (req, res) => {
  const { id } = req.params;
  await prisma.conversation.delete({ where: { id } });
  res.json({ success: true });
});

app.get('/logs', async (req, res) => {
  const { conversationId } = req.query;
  const whereClause = conversationId ? { conversationId: String(conversationId) } : {};
  if (!req.query.page) {
    const logs = await prisma.inferenceLog.findMany({ where: whereClause, orderBy: { timestamp: 'desc' }, take: 100 });
    return res.json(logs);
  }
  const { page, pageSize, skip, take } = paginate(req);
  const total = await prisma.inferenceLog.count({ where: whereClause });
  const data = await prisma.inferenceLog.findMany({ where: whereClause, orderBy: { timestamp: 'desc' }, skip, take });
  res.json({ data, total, page, pageSize, totalPages: Math.ceil(total / pageSize) });
});

app.get('/throughput', async (req, res) => {
  const { timeRange } = req.query;
  const now = new Date();
  let startTime = new Date();

  if (timeRange === '1h') startTime.setHours(now.getHours() - 1);
  else if (timeRange === '24h') startTime.setHours(now.getHours() - 24);
  else if (timeRange === '7d') startTime.setDate(now.getDate() - 7);
  else startTime.setHours(now.getHours() - 1);

  const logs = await prisma.inferenceLog.findMany({
    where: { timestamp: { gte: startTime } },
    orderBy: { timestamp: 'asc' }
  });

  const total = logs.length;
  const success = logs.filter(l => l.status === 'success').length;
  const failure = logs.filter(l => l.status === 'failure').length;
  const cancelled = logs.filter(l => l.status === 'cancelled').length;

  const seconds = Math.max(1, (now.getTime() - startTime.getTime()) / 1000);
  const minutes = Math.max(1, seconds / 60);
  
  const rps = total / seconds;
  const rpm = total / minutes;

  const chartMap = new Map<string, number>();
  logs.forEach(l => {
    const date = new Date(l.timestamp);
    let key = '';
    if (timeRange === '1h') {
      key = `${date.getHours().toString().padStart(2, '0')}:${date.getMinutes().toString().padStart(2, '0')}`;
    } else {
      key = `${(date.getMonth()+1)}/${date.getDate()} ${date.getHours().toString().padStart(2, '0')}:00`;
    }
    chartMap.set(key, (chartMap.get(key) || 0) + 1);
  });

  const chartData = Array.from(chartMap.entries()).map(([time, count]) => ({ time, count }));

  res.json({
    total,
    success,
    failure,
    cancelled,
    rps: rps.toFixed(2),
    rpm: rpm.toFixed(2),
    successRate: total ? ((success/total)*100).toFixed(1) : "0.0",
    failureRate: total ? ((failure/total)*100).toFixed(1) : "0.0",
    cancellationRate: total ? ((cancelled/total)*100).toFixed(1) : "0.0",
    chartData
  });
});

// --- SECURITY PRODUCT ENDPOINTS ---

const VALID_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const VALID_STATUSES = ['OPEN', 'TRIAGED', 'RESOLVED', 'FALSE_POSITIVE'];
const VALID_SOURCES = ['SAST', 'DEPENDENCY', 'API', 'MANUAL'];
const VALID_DECISIONS = ['ACCEPTED', 'REJECTED', 'MODIFIED'];

app.get('/findings/stats', async (req, res) => {
  try {
    const total = await prisma.securityFinding.count();
    const open = await prisma.securityFinding.count({ where: { status: 'OPEN' } });
    const triaged = await prisma.securityFinding.count({ where: { status: 'TRIAGED' } });
    const resolved = await prisma.securityFinding.count({ where: { status: 'RESOLVED' } });
    const falsePositive = await prisma.securityFinding.count({ where: { status: 'FALSE_POSITIVE' } });

    const critical = await prisma.securityFinding.count({ where: { severity: 'CRITICAL' } });
    const high = await prisma.securityFinding.count({ where: { severity: 'HIGH' } });
    const medium = await prisma.securityFinding.count({ where: { severity: 'MEDIUM' } });
    const low = await prisma.securityFinding.count({ where: { severity: 'LOW' } });
    const info = await prisma.securityFinding.count({ where: { severity: 'INFO' } });

    const sast = await prisma.securityFinding.count({ where: { source: 'SAST' } });
    const dependency = await prisma.securityFinding.count({ where: { source: 'DEPENDENCY' } });
    const apiSource = await prisma.securityFinding.count({ where: { source: 'API' } });
    const manual = await prisma.securityFinding.count({ where: { source: 'MANUAL' } });

    const recent = await prisma.securityFinding.findMany({
      orderBy: { createdAt: 'desc' },
      take: 5
    });

    res.json({
      total,
      open,
      triaged,
      resolved,
      falsePositive,
      bySeverity: { CRITICAL: critical, HIGH: high, MEDIUM: medium, LOW: low, INFO: info },
      bySource: { SAST: sast, DEPENDENCY: dependency, API: apiSource, MANUAL: manual },
      recentFindings: recent
    });
  } catch (error: any) {
    logger.error({ error }, 'Error fetching finding stats');
    res.status(500).json({ error: 'Failed to retrieve finding stats' });
  }
});

app.get('/findings', async (req, res) => {
  try {
    const { severity, status, source, q } = req.query;
    const where: any = {};

    if (severity && VALID_SEVERITIES.includes(String(severity).toUpperCase())) {
      where.severity = String(severity).toUpperCase();
    }
    if (status && VALID_STATUSES.includes(String(status).toUpperCase())) {
      where.status = String(status).toUpperCase();
    }
    if (source && VALID_SOURCES.includes(String(source).toUpperCase())) {
      where.source = String(source).toUpperCase();
    }
    if (q) {
      const term = String(q);
      where.OR = [
        { title: { contains: term } },
        { description: { contains: term } },
        { cwe: { contains: term } },
        { cve: { contains: term } },
        { file: { contains: term } },
        { repository: { contains: term } },
        { findingId: { contains: term } }
      ];
    }

    if (!req.query.page) {
      const data = await prisma.securityFinding.findMany({ where, orderBy: { createdAt: 'desc' } });
      return res.json(data);
    }

    const { page, pageSize, skip, take } = paginate(req);
    const total = await prisma.securityFinding.count({ where });
    const data = await prisma.securityFinding.findMany({ where, orderBy: { createdAt: 'desc' }, skip, take });

    res.json({ data, total, page, pageSize, totalPages: Math.ceil(total / pageSize) });
  } catch (error: any) {
    logger.error({ error }, 'Error fetching findings');
    res.status(500).json({ error: 'Failed to fetch findings' });
  }
});

app.get('/findings/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const ownerId = (req as any).user?.username || 'admin';
    const owned = await dashboardService.getOwnerFindingById(id, ownerId);
    if (!owned) {
      return res.status(404).json({ error: 'Finding not found' });
    }
    const finding = await prisma.securityFinding.findFirst({
      where: { id: owned.id },
      include: { auditLogs: { orderBy: { timestamp: 'desc' } } }
    });

    if (!finding) {
      return res.status(404).json({ error: 'Finding not found' });
    }

    res.json(finding);
  } catch (error: any) {
    logger.error({ error }, 'Error fetching finding detail');
    res.status(500).json({ error: 'Failed to fetch finding detail' });
  }
});

app.post('/findings', async (req, res) => {
  try {
    const {
      findingId, title, description, severity = 'MEDIUM', status = 'OPEN', source = 'SAST',
      ruleId, cwe, cve, file, line, codeSnippet, repository = 'default-repo', branch = 'main', assignedUser
    } = req.body;

    if (!title || typeof title !== 'string') {
      return res.status(400).json({ error: 'Title is required' });
    }

    const sev = String(severity).toUpperCase();
    const stat = String(status).toUpperCase();
    const src = String(source).toUpperCase();

    if (!VALID_SEVERITIES.includes(sev)) {
      return res.status(400).json({ error: `Invalid severity. Allowed: ${VALID_SEVERITIES.join(', ')}` });
    }
    if (!VALID_STATUSES.includes(stat)) {
      return res.status(400).json({ error: `Invalid status. Allowed: ${VALID_STATUSES.join(', ')}` });
    }
    if (!VALID_SOURCES.includes(src)) {
      return res.status(400).json({ error: `Invalid source. Allowed: ${VALID_SOURCES.join(', ')}` });
    }

    const fId = findingId || `SEC-${Date.now().toString().slice(-6)}`;

    const finding = await prisma.securityFinding.create({
      data: {
        findingId: fId,
        title,
        description: description || title,
        severity: sev,
        status: stat,
        source: src,
        ruleId, cwe, cve, file,
        line: line ? Number(line) : null,
        codeSnippet, repository, branch, assignedUser
      }
    });

    const ownerUsername = (req as any).user?.username || 'admin';
    dashboardService.setFindingOwner(finding.id, ownerUsername);

    await prisma.auditLog.create({
      data: {
        findingId: finding.id,
        userId: ownerUsername,
        action: 'FINDING_CREATED',
        details: JSON.stringify({ title, severity: sev, source: src, createdBy: ownerUsername })
      }
    });

    res.status(201).json(finding);
  } catch (error: any) {
    logger.error({ error }, 'Error creating finding');
    res.status(500).json({ error: error.message || 'Failed to create finding' });
  }
});

app.patch('/findings/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const ownerId = (req as any).user?.username || 'admin';
    const existing = await dashboardService.getOwnerFindingById(id, ownerId);
    if (!existing) {
      return res.status(404).json({ error: 'Finding not found' });
    }

    const { severity, status, source, title, description, assignedUser, remediation } = req.body;
    const updateData: any = {};

    if (severity) {
      const sev = String(severity).toUpperCase();
      if (!VALID_SEVERITIES.includes(sev)) return res.status(400).json({ error: 'Invalid severity' });
      updateData.severity = sev;
    }
    if (status) {
      const stat = String(status).toUpperCase();
      if (!VALID_STATUSES.includes(stat)) return res.status(400).json({ error: 'Invalid status' });
      updateData.status = stat;
    }
    if (source) {
      const src = String(source).toUpperCase();
      if (!VALID_SOURCES.includes(src)) return res.status(400).json({ error: 'Invalid source' });
      updateData.source = src;
    }
    if (title) updateData.title = title;
    if (description) updateData.description = description;
    if (assignedUser) updateData.assignedUser = assignedUser;
    if (remediation) updateData.remediation = remediation;

    const updated = await prisma.securityFinding.update({
      where: { id: existing.id },
      data: updateData
    });

    await prisma.auditLog.create({
      data: {
        findingId: existing.id,
        userId: (req as any).user?.username || 'system',
        action: 'FINDING_UPDATED',
        details: JSON.stringify({ updatedFields: Object.keys(updateData), previousValues: existing })
      }
    });

    res.json(updated);
  } catch (error: any) {
    logger.error({ error }, 'Error updating finding');
    res.status(500).json({ error: 'Failed to update finding' });
  }
});

app.delete('/findings/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const ownerId = (req as any).user?.username || 'admin';
    const existing = await dashboardService.getOwnerFindingById(id, ownerId);
    if (!existing) return res.status(404).json({ error: 'Finding not found' });

    await prisma.securityFinding.delete({ where: { id: existing.id } });

    await prisma.auditLog.create({
      data: {
        findingId: null,
        userId: (req as any).user?.username || 'system',
        action: 'FINDING_DELETED',
        details: JSON.stringify({ findingId: existing.findingId, title: existing.title })
      }
    });

    res.json({ success: true });
  } catch (error: any) {
    logger.error({ error }, 'Error deleting finding');
    res.status(500).json({ error: 'Failed to delete finding' });
  }
});

app.post('/findings/:id/triage', async (req, res) => {
  try {
    const { id } = req.params;
    const { provider = 'groq', model } = req.body || {};
    const ownerId = (req as any).user?.username || 'admin';

    const finding = await dashboardService.getOwnerFindingById(id, ownerId);
    if (!finding) return res.status(404).json({ error: 'Finding not found' });

    // Fetch indexed security knowledge chunks for Grounded RAG
    const chunks = await prisma.securityChunk.findMany({
      include: { document: true }
    });

    const pipeline = new ProductionRAGPipeline();
    const groundedResult = await pipeline.executeGroundedTriage(finding, chunks, provider, model);

    const analysisObj = {
      summary: `${finding.title} grounded analysis.`,
      factsAndEvidence: groundedResult.factsAndEvidence,
      aiAssessment: groundedResult.aiAssessment,
      recommendation: groundedResult.recommendation,
      uncertainty: groundedResult.uncertainty,
      citations: groundedResult.citations,
      rawResponse: groundedResult.rawResponse,
      telemetry: groundedResult.telemetry,
      retrievedChunksCount: groundedResult.retrievedChunks.length,
      generatedAt: new Date().toISOString()
    };

    const updated = await prisma.securityFinding.update({
      where: { id: finding.id },
      data: {
        aiAnalysis: JSON.stringify(analysisObj),
        aiConfidence: groundedResult.confidenceScore,
        aiConfidenceReason: groundedResult.retrievedChunks.length > 0
          ? `Grounded in ${groundedResult.retrievedChunks.length} security knowledge docs with verified citations.`
          : 'Analyzed using finding snippet context (no knowledge docs retrieved).',
        remediation: groundedResult.recommendation || groundedResult.rawResponse,
        status: 'TRIAGED'
      }
    });

    await prisma.auditLog.create({
      data: {
        findingId: finding.id,
        userId: (req as any).user?.username || 'system',
        action: 'TRIAGE_GENERATED',
        details: JSON.stringify({
          status: 'TRIAGED',
          aiConfidence: groundedResult.confidenceScore,
          citationsCount: groundedResult.citations.length,
          telemetry: groundedResult.telemetry
        })
      }
    });

    res.json({
      ...updated,
      aiAnalysisObj: analysisObj,
      groundedResult
    });

  } catch (error: any) {
    logger.error({ error }, 'Error in AI triage endpoint');
    res.status(500).json({ error: error.message || 'AI triage failed' });
  }
});

app.post('/findings/:id/decision', async (req, res) => {
  try {
    const { id } = req.params;
    const { decision, notes, newSeverity, newStatus } = req.body;

    const dec = String(decision).toUpperCase();
    if (!VALID_DECISIONS.includes(dec)) {
      return res.status(400).json({ error: `Invalid decision. Allowed: ${VALID_DECISIONS.join(', ')}` });
    }

    const ownerId = (req as any).user?.username || 'admin';
    const finding = await dashboardService.getOwnerFindingById(id, ownerId);
    if (!finding) return res.status(404).json({ error: 'Finding not found' });

    let updatedStatus = finding.status;
    if (newStatus && VALID_STATUSES.includes(String(newStatus).toUpperCase())) {
      updatedStatus = String(newStatus).toUpperCase();
    } else if (dec === 'ACCEPTED') {
      updatedStatus = 'RESOLVED';
    } else if (dec === 'REJECTED') {
      updatedStatus = 'FALSE_POSITIVE';
    }

    let updatedSeverity = finding.severity;
    if (newSeverity && VALID_SEVERITIES.includes(String(newSeverity).toUpperCase())) {
      updatedSeverity = String(newSeverity).toUpperCase();
    }

    const username = (req as any).user?.username || 'admin';

    const updated = await prisma.securityFinding.update({
      where: { id: finding.id },
      data: {
        humanDecision: dec,
        humanDecisionBy: username,
        humanDecisionAt: new Date(),
        status: updatedStatus,
        severity: updatedSeverity
      }
    });

    await prisma.auditLog.create({
      data: {
        findingId: finding.id,
        userId: username,
        action: `DECISION_${dec}`,
        details: JSON.stringify({ decision: dec, notes: notes || '', previousStatus: finding.status, newStatus: updatedStatus, newSeverity: updatedSeverity })
      }
    });

    res.json(updated);
  } catch (error: any) {
    logger.error({ error }, 'Error saving human decision');
    res.status(500).json({ error: 'Failed to record decision' });
  }
});

app.get('/audit-logs', async (req, res) => {
  try {
    const { findingId, action } = req.query;
    const where: any = {};
    if (findingId) where.findingId = String(findingId);
    if (action) where.action = String(action);

    if (!req.query.page) {
      const logs = await prisma.auditLog.findMany({
        where,
        orderBy: { timestamp: 'desc' },
        include: { finding: { select: { findingId: true, title: true } } }
      });
      return res.json(logs);
    }

    const { page, pageSize, skip, take } = paginate(req);
    const total = await prisma.auditLog.count({ where });
    const data = await prisma.auditLog.findMany({
      where,
      orderBy: { timestamp: 'desc' },
      skip, take,
      include: { finding: { select: { findingId: true, title: true } } }
    });

    res.json({ data, total, page, pageSize, totalPages: Math.ceil(total / pageSize) });
  } catch (error: any) {
    logger.error({ error }, 'Error fetching audit logs');
    res.status(500).json({ error: 'Failed to fetch audit logs' });
  }
});

app.get('/knowledge-docs', async (req, res) => {
  try {
    const docs = await prisma.securityKnowledgeDoc.findMany({
      orderBy: { uploadedAt: 'desc' },
      include: { chunks: true }
    });
    res.json(docs);
  } catch (error: any) {
    logger.error({ error }, 'Error fetching knowledge docs');
    res.status(500).json({ error: 'Failed to fetch knowledge docs' });
  }
});

app.post('/knowledge-docs', async (req, res) => {
  try {
    const { title, source = 'MANUAL', category = 'General', cwe, cve, fileType = 'TXT', content } = req.body;
    if (!title || !content) {
      return res.status(400).json({ error: 'Title and content are required' });
    }

    // 1. Parse Document
    const parsedDoc = DocumentParser.parse(
      title,
      content,
      fileType as DocumentFileType,
      source,
      category,
      cwe,
      cve
    );

    // 2. Intelligent Chunking with provenance
    const placeholderDocId = `doc-${Date.now()}`;
    const chunksData = IntelligentChunker.chunkDocument(parsedDoc, placeholderDocId, {
      chunkSize: 500,
      overlap: 50,
      sectionAware: true
    });

    // 3. Compute Embeddings
    const embeddingProvider = getEmbeddingProvider();
    const chunkPromises = chunksData.map(async (c) => {
      const vector = await embeddingProvider.embedText(c.content);
      return {
        content: c.content,
        chunkIndex: c.chunkIndex,
        metadata: JSON.stringify(c.metadata),
        embedding: JSON.stringify(vector)
      };
    });
    const preparedChunks = await Promise.all(chunkPromises);

    // 4. Save to database
    const doc = await prisma.securityKnowledgeDoc.create({
      data: {
        title: parsedDoc.title,
        source: parsedDoc.source,
        category: parsedDoc.category,
        cwe: parsedDoc.cwe || null,
        cve: parsedDoc.cve || null,

        fileType: parsedDoc.fileType,
        status: 'INDEXED',
        chunks: {
          create: preparedChunks
        }
      },
      include: { chunks: true }
    });

    res.status(201).json(doc);
  } catch (error: any) {
    logger.error({ error }, 'Error creating knowledge doc');
    res.status(500).json({ error: error.message || 'Failed to create document' });
  }
});

// ==========================================
// RAG DEBUG & RETRIEVAL INSPECTOR ENDPOINTS
// ==========================================

app.post('/api/rag/search', authMiddleware, async (req, res) => {
  try {
    const { query, topK = 5, strategy = 'hybrid_rerank', filters } = req.body || {};
    if (!query || typeof query !== 'string') {
      return res.status(400).json({ error: 'Query parameter is required' });
    }

    const chunks = await prisma.securityChunk.findMany({
      include: { document: true }
    });

    const pipeline = new ProductionRAGPipeline();
    const searchResult = await pipeline.runSearch(query, chunks, Number(topK), strategy, filters);

    res.json({
      query,
      topK: Number(topK),
      strategy,
      filters,
      metrics: searchResult.metrics,
      resultsCount: searchResult.results.length,
      results: searchResult.results
    });
  } catch (error: any) {
    logger.error({ error }, 'Error in /api/rag/search');
    res.status(500).json({ error: 'Failed to run RAG search' });
  }
});

app.post('/api/rag/evaluate', authMiddleware, async (req, res) => {
  try {
    const { topK = 5 } = req.body || {};
    const chunks = await prisma.securityChunk.findMany({
      include: { document: true }
    });

    const metrics = await RAGEvaluationEngine.runBenchmark(chunks, Number(topK));
    res.json({
      topK: Number(topK),
      totalChunksIndexed: chunks.length,
      evaluatedAt: new Date().toISOString(),
      metrics
    });
  } catch (error: any) {
    logger.error({ error }, 'Error in /api/rag/evaluate');
    res.status(500).json({ error: 'Failed to execute RAG evaluation' });
  }
});


app.delete('/knowledge-docs/:id', async (req, res) => {
  try {
    const { id } = req.params;
    await prisma.securityKnowledgeDoc.delete({ where: { id } });
    res.json({ success: true });
  } catch (error: any) {
    logger.error({ error }, 'Error deleting knowledge doc');
    res.status(500).json({ error: 'Failed to delete document' });
  }
});

const PORT = process.env.PORT || 3001;
const server = app.listen(PORT, async () => {
  try {
    await seedDatabase();
  } catch (err) {
    logger.error({ err }, 'Error during seed execution on startup');
  }
  logger.info(`Backend running on http://localhost:${PORT}`);
});


const gracefulShutdown = async (signal: string) => {
  logger.info(`Received ${signal}, shutting down gracefully...`);
  server.close(async () => {
    logger.info('HTTP server closed.');
    await prisma.$disconnect();
    logger.info('Prisma disconnected.');
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
};

process.on('SIGINT', () => gracefulShutdown('SIGINT'));
process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));

process.on('uncaughtException', (err) => {
  logger.fatal({ err }, 'Uncaught Exception');
  process.exit(1);
});

process.on('unhandledRejection', (reason) => {
  logger.fatal({ reason }, 'Unhandled Rejection');
  process.exit(1);
});
