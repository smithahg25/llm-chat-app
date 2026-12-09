import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';

const FRONTEND_URL = process.env.E2E_FRONTEND_URL || 'http://127.0.0.1:5179';
const USERNAME = process.env.E2E_USERNAME || 'admin';
const PASSWORD = process.env.E2E_PASSWORD || 'admin123';
const CHROME_PATH = process.env.CHROME_PATH || '/usr/bin/google-chrome';

async function runE2E() {
  console.log(`Launching Chrome (${CHROME_PATH}) against ${FRONTEND_URL}...`);
  const browser = await chromium.launch({
    executablePath: CHROME_PATH,
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  const context = await browser.newContext({ acceptDownloads: true });
  const page = await context.newPage();

  const consoleErrors = [];
  page.on('pageerror', (err) => consoleErrors.push(err.message));

  try {
    // 1. Login
    await page.goto(FRONTEND_URL, { waitUntil: 'networkidle' });
    const inputs = page.locator('form input');
    await inputs.nth(0).fill(USERNAME);
    await inputs.nth(1).fill(PASSWORD);
    await page.locator('form button[type="submit"]').click();

    // Wait for authenticated shell
    await page.getByText('Security Dashboard').first().waitFor({ timeout: 15000 });
    console.log('✓ 1. Logged in successfully');

    // 2. Open Security Dashboard
    await page.getByText('Security Dashboard').first().click();
    await page.getByText('Export CSV').waitFor({ timeout: 15000 });
    await page.getByText('Export PDF Report').waitFor({ timeout: 15000 });
    console.log('✓ 2. Security Dashboard loaded');

    // 3. View a Finding (via Dashboard "Inspect" button or Findings tab)
    const inspectBtn = page.getByRole('button', { name: /Inspect/i }).first();
    if ((await inspectBtn.count()) > 0) {
      await inspectBtn.click();
    } else {
      await page.getByText('Findings').first().click();
      await page.locator('table tbody tr').first().waitFor({ timeout: 15000 });
      await page.locator('table tbody tr').first().click();
    }

    // 4. Verify Risk & Remediation sections in modal and run Security Workflow
    await page.getByText('Security Workflow Orchestration').waitFor({ timeout: 15000 });
    await page
      .getByText('Deterministic Risk Assessment (CVSS + EPSS + Business Context)')
      .waitFor({ timeout: 15000 });
    await page
      .getByText('AI Remediation Recommendation (RAG-Grounded)')
      .waitFor({ timeout: 15000 });
    console.log('✓ 3. Finding detail modal (Risk, Remediation, Workflow) rendered');

    const runWorkflowBtn = page.getByRole('button', { name: /Run Full Security Workflow/i });
    await runWorkflowBtn.click();

    // Wait for workflow completion badge/status (allows up to 60s for live Groq + EPSS)
    await page
      .locator('text=/COMPLETED|NEEDS_REVIEW/')
      .first()
      .waitFor({ timeout: 60000 });
    console.log('✓ 4. Full 5-stage Security Workflow executed and rendered');

    // Close modal via the modal header X button
    const modalCloseX = page.locator('.max-w-5xl button').first();
    if (await modalCloseX.isVisible().catch(() => false)) {
      await modalCloseX.click();
      await page.locator('.max-w-5xl').waitFor({ state: 'hidden', timeout: 5000 }).catch(() => {});
    }

    // 5. Return to Dashboard and Export CSV + PDF
    await page.getByRole('button', { name: /Dashboard/i }).first().click();
    await page.getByRole('button', { name: /Export CSV/i }).waitFor({ timeout: 15000 });

    const [csvDownload] = await Promise.all([
      page.waitForEvent('download', { timeout: 15000 }),
      page.getByRole('button', { name: /Export CSV/i }).click(),
    ]);
    assert.match(csvDownload.suggestedFilename(), /\.csv$/i);
    console.log(`✓ 5. Exported CSV (${csvDownload.suggestedFilename()})`);

    const [pdfDownload] = await Promise.all([
      page.waitForEvent('download', { timeout: 15000 }),
      page.getByRole('button', { name: /Export PDF Report/i }).click(),
    ]);
    assert.match(pdfDownload.suggestedFilename(), /\.pdf$/i);
    console.log(`✓ 6. Exported PDF (${pdfDownload.suggestedFilename()})`);

    assert.equal(consoleErrors.length, 0, `Unexpected page errors: ${consoleErrors.join('; ')}`);
    console.log('\nALL PLAYWRIGHT E2E TESTS PASSED!');
  } finally {
    await browser.close();
  }
}

runE2E().catch((err) => {
  console.error('Playwright E2E failed:', err);
  process.exit(1);
});

