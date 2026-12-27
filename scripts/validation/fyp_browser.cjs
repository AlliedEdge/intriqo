const { join } = require('node:path')
const assert = require('node:assert/strict')
const [pkg, executablePath, base, out, finding, verifyMl] = process.argv.slice(2)
const { chromium } = require(pkg)

async function verify() {
  const token = process.env.FYP_BROWSER_TOKEN
  const reviewerToken = process.env.FYP_REVIEWER_TOKEN
  delete process.env.FYP_BROWSER_TOKEN
  delete process.env.FYP_REVIEWER_TOKEN
  assert(token, 'Missing disposable browser credential')
  const browser = await chromium.launch({ executablePath, headless: true })
  try {
    const page = await browser.newPage({ viewport: {width: 1440, height: 1000}, reducedMotion: 'reduce' })
    await page.addInitScript(value => sessionStorage.setItem('intriqo.access-token', value), token)
    if (verifyMl) {
      await page.goto(base + '/events?view=shadow')
      await page.getByRole('heading', { name: 'ML classifications' }).waitFor()
      await page.locator('tbody tr').first().waitFor()
      assert.equal(await page.locator('tbody tr').count(), 5)
      await page.getByText('Below threshold', { exact: true }).first().waitFor()
      await page.screenshot({ path: join(out, 'classification-history.png'), animations: 'disabled' })
      await page.locator('tbody tr').first().getByRole('link').click()
      await page.getByText('Bundle SHA-256').waitFor()
      assert.equal(await page.getByRole('heading', { name: 'Investigation action' }).count(), 0)
      await page.screenshot({ path: join(out, 'classification-detail.png'), animations: 'disabled' })
    }
    await page.goto(base + '/findings/' + encodeURIComponent(finding))
    await page.getByText('Policy decisions', { exact: true }).waitFor()
    await page.getByRole('heading', { name: /^DENY/ }).first().waitFor()
    await page.screenshot({ path: join(out, 'policy-finding.png'), fullPage: true, animations: 'disabled' })
    console.log('Browser verified the persisted policy denial.')
    if (verifyMl) console.log('Browser verified five classifications and read-only detail.')
    if (reviewerToken) {
      const reviewer = await browser.newPage({ viewport: {width: 1440, height: 1000}, reducedMotion: 'reduce' })
      await reviewer.addInitScript(value => sessionStorage.setItem('intriqo.access-token', value), reviewerToken)
      await reviewer.goto(base + '/approvals')
      const item = reviewer.getByRole('row').filter({ hasText: 'Redacted incident summary' })
      await item.getByRole('button', { name: 'Approve', exact: true }).waitFor()
      await reviewer.screenshot({ path: join(out, 'approval-queue.png'), animations: 'disabled' })
      await item.getByRole('button', { name: 'Approve', exact: true }).click()
      await reviewer.getByText('Review status is approved.').waitFor()
      await reviewer.getByLabel('Review status').selectOption('APPROVED')
      await item.getByRole('button', { name: 'Export sandbox summary' }).click()
      await reviewer.getByRole('heading', { name: 'Sandbox execution receipt' }).waitFor()
      await reviewer.getByText('PORT_SCAN', { exact: true }).waitFor()
      await reviewer.screenshot({ path: join(out, 'sandbox-receipt.png'), animations: 'disabled' })
      console.log('Browser verified independent approval and the redacted sandbox execution receipt.')
    }
  } finally {
    await browser.close()
  }
}

verify().catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
