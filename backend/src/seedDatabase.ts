import { PrismaClient } from '@prisma/client';
import { PrismaBetterSqlite3 } from '@prisma/adapter-better-sqlite3';
import dotenv from 'dotenv';
import { getEmbeddingProvider } from './rag';


dotenv.config();

const adapter = new PrismaBetterSqlite3({ url: process.env.DATABASE_URL || 'file:./dev.db' });
const prisma = new PrismaClient({ adapter });

export async function seedDatabase() {
  const count = await prisma.securityFinding.count();
  if (count > 0) {
    console.log('Database already seeded with security findings.');
    return;
  }

  console.log('Seeding initial security findings and knowledge documents...');

  const finding1 = await prisma.securityFinding.create({
    data: {
      findingId: 'SAST-2026-001',
      title: 'SQL Injection in User Authentication Handler',
      description: 'Raw string concatenation identified in SQL query execution inside auth controller. User input from req.body.username is directly interpolated into query context.',
      severity: 'CRITICAL',
      status: 'OPEN',
      source: 'SAST',
      ruleId: 'SEC-RULE-SQLI-01',
      cwe: 'CWE-89',
      cve: 'CVE-2024-21626',
      file: 'src/controllers/authController.ts',
      line: 42,
      codeSnippet: `const query = "SELECT * FROM users WHERE username = '" + req.body.username + "' AND password = '" + hashedPassword + "'";\nconst user = await db.raw(query);`,
      repository: 'hms-backend-service',
      branch: 'main',
      assignedUser: 'sec-eng-smitha',
      aiAnalysis: JSON.stringify({
        summary: 'Direct string concatenation in database query permits unescaped SQL syntax injection.',
        whyItMatters: 'An attacker can bypass authentication or extract sensitive customer records via payload injection.',
        evidence: 'Raw query concatenation observed on line 42 without parameterized parameters.',
        exploitability: 'High - trivially exploitable via POST authentication requests.',
        businessImpact: 'Total data breach, unauthorized administrative system access.',
        remediation: 'Use parameterized queries or Prisma ORM prepared statements.',
        confidence: 0.95,
        confidenceReason: 'Static analysis matched unambiguous raw string interpolation pattern in SQL invocation.'
      }),
      aiConfidence: 0.95,
      aiConfidenceReason: 'Static analysis matched unambiguous raw string interpolation pattern.',
      remediation: 'Replace string concatenation with parameterized SQL bindings: `SELECT * FROM users WHERE username = $1 AND password = $2`',
    }
  });

  const finding2 = await prisma.securityFinding.create({
    data: {
      findingId: 'DEP-2026-002',
      title: 'Vulnerable Express Version (CVE-2024-37890)',
      description: 'Outdated dependency version of express detected in package.json containing known prototype pollution vulnerability.',
      severity: 'HIGH',
      status: 'OPEN',
      source: 'DEPENDENCY',
      ruleId: 'DEP-AUDIT-004',
      cwe: 'CWE-1321',
      cve: 'CVE-2024-37890',
      file: 'package.json',
      line: 18,
      codeSnippet: `"dependencies": {\n  "express": "4.16.1"\n}`,
      repository: 'hms-backend-service',
      branch: 'main',
      assignedUser: 'dev-team-lead',
      aiAnalysis: JSON.stringify({
        summary: 'Express version 4.16.1 allows prototype pollution via specially crafted request bodies.',
        whyItMatters: 'Can lead to remote code execution or application crash under specific middleware configurations.',
        evidence: 'package.json specifies fixed outdated release v4.16.1.',
        exploitability: 'Medium - depends on JSON parser middleware options.',
        businessImpact: 'Potential denial of service or execution control hijack.',
        remediation: 'Upgrade express to version 4.19.2 or higher.',
        confidence: 0.98,
        confidenceReason: 'Dependency lock file matches exact vulnerable CVE registry version.'
      }),
      aiConfidence: 0.98,
      aiConfidenceReason: 'Dependency lock file matches exact vulnerable CVE registry version.',
      remediation: 'Execute `npm install express@^4.19.2` to update dependency.',
    }
  });

  const finding3 = await prisma.securityFinding.create({
    data: {
      findingId: 'API-2026-003',
      title: 'Missing Authorization Check on Patient Record Export',
      description: 'Endpoint `/api/v1/patients/{id}/export` allows unauthenticated or low-privilege users to retrieve full patient medical history (BOLA / IDOR).',
      severity: 'HIGH',
      status: 'TRIAGED',
      source: 'API',
      ruleId: 'API-SEC-BOLA-02',
      cwe: 'CWE-639',
      cve: 'CVE-2024-9981',
      file: 'src/routes/patientRoutes.ts',
      line: 88,
      codeSnippet: `router.get('/patients/:id/export', async (req, res) => {\n  const patient = await Patient.findById(req.params.id);\n  res.json(patient);\n});`,
      repository: 'hms-api-gateway',
      branch: 'feature/export',
      assignedUser: 'sec-eng-smitha',
      aiAnalysis: JSON.stringify({
        summary: 'Broken Object Level Authorization allows arbitrary patient profile data extraction.',
        whyItMatters: 'Violates HIPAA / GDPR compliance by exposing protected health information.',
        evidence: 'Endpoint handler lacks request.user authorization check matching req.params.id.',
        exploitability: 'High - ID enumeration exposes all patient files.',
        businessImpact: 'Regulatory fines, severe privacy breach.',
        remediation: 'Add ownership verification middleware `verifyPatientAccess(req.user, req.params.id)`.',
        confidence: 0.92,
        confidenceReason: 'Route handler completely lacks authorization verification middleware.'
      }),
      aiConfidence: 0.92,
      aiConfidenceReason: 'Route handler completely lacks authorization verification middleware.',
      remediation: 'Enforce RBAC and IDOR authorization check middleware prior to returning resource payload.',
    }
  });

  const finding4 = await prisma.securityFinding.create({
    data: {
      findingId: 'MAN-2026-004',
      title: 'Hardcoded JWT Signing Secret in Default Environment Config',
      description: 'Manual code audit revealed hardcoded fallback JWT secret "super-secret-jwt-key" committed directly into source code.',
      severity: 'MEDIUM',
      status: 'OPEN',
      source: 'MANUAL',
      ruleId: 'SECRET-HARDFEST-01',
      cwe: 'CWE-798',
      cve: 'N/A',
      file: 'src/config.ts',
      line: 12,
      codeSnippet: `const JWT_SECRET = process.env.JWT_SECRET || 'super-secret-jwt-key';`,
      repository: 'hms-backend-service',
      branch: 'main',
      assignedUser: 'devops-lead',
      aiAnalysis: JSON.stringify({
        summary: 'Hardcoded fallback secret allows attackers to forge valid authentication tokens.',
        whyItMatters: 'Anyone reading the repository can forge JWT tokens with admin privileges.',
        evidence: 'Literal fallback string stringified inside source file.',
        exploitability: 'High if repository is accessible or binary decompiled.',
        businessImpact: 'Authentication bypass across environments sharing default config.',
        remediation: 'Enforce secret loading from secret manager and crash server if JWT_SECRET is unset.',
        confidence: 0.99,
        confidenceReason: 'Literal fallback secret string detected in source configuration.'
      }),
      aiConfidence: 0.99,
      aiConfidenceReason: 'Literal fallback secret string detected in source configuration.',
      remediation: 'Mandate strict environment variable validation on boot; remove fallback default secrets.',
    }
  });

  await prisma.auditLog.createMany({
    data: [
      {
        findingId: finding1.id,
        userId: 'system-seed',
        action: 'FINDING_CREATED',
        details: JSON.stringify({ note: 'Initial SAST finding imported from scanner.' })
      },
      {
        findingId: finding3.id,
        userId: 'admin',
        action: 'TRIAGE_GENERATE',
        details: JSON.stringify({ note: 'AI Triage completed with 0.92 confidence score.' })
      }
    ]
  });

  const embeddingProvider = getEmbeddingProvider();

  const owaspText = 'Injection flaws, such as SQL, NoSQL, OS, and LDAP injection, occur when untrusted data is sent to an interpreter as part of a command or query. The attacker hostile data can trick the interpreter into executing unintended commands or accessing data without proper authorization. Prevention requires using a safe API which avoids the use of the interpreter entirely or provides a parameterized interface or ORM.';
  const owaspVec = await embeddingProvider.embedText(owaspText);

  const doc1 = await prisma.securityKnowledgeDoc.create({
    data: {
      title: 'OWASP Top 10 - A03:2021 Injection Guidelines',
      source: 'OWASP',
      category: 'Secure Coding',
      cwe: 'CWE-89',
      version: '2021.1'
    }
  });

  await prisma.securityChunk.create({
    data: {
      documentId: doc1.id,
      content: owaspText,
      chunkIndex: 0,
      metadata: JSON.stringify({ documentTitle: 'OWASP Top 10 - A03:2021 Injection Guidelines', section: 'Description & Mitigation', page: 1, cwe: 'CWE-89', source: 'OWASP', category: 'Secure Coding' }),
      embedding: JSON.stringify(owaspVec)
    }
  });

  const apiBolaText = 'APIs tend to expose endpoints that handle object identifiers, creating a wide attack surface of Object Level Access Control issues. Object level authorization checks should be considered in every function that accesses a data source using an input from the user. Implement authorization mechanisms that validate if the logged-in user has access to perform the requested action on the target object.';
  const apiBolaVec = await embeddingProvider.embedText(apiBolaText);

  const doc2 = await prisma.securityKnowledgeDoc.create({
    data: {
      title: 'API Security Top 10 - API1:2023 Broken Object Level Authorization',
      source: 'OWASP',
      category: 'API Security',
      cwe: 'CWE-639',
      version: '2023.1'
    }
  });

  await prisma.securityChunk.create({
    data: {
      documentId: doc2.id,
      content: apiBolaText,
      chunkIndex: 0,
      metadata: JSON.stringify({ documentTitle: 'API Security Top 10 - API1:2023 Broken Object Level Authorization', section: 'BOLA Guidance', page: 1, cwe: 'CWE-639', source: 'OWASP', category: 'API Security' }),
      embedding: JSON.stringify(apiBolaVec)
    }
  });



  console.log('Database seeding complete!');
}

if (require.main === module) {
  seedDatabase()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
