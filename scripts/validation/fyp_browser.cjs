const { join } = require('node:path')
const assert = require('node:assert/strict')
const [pkg, executablePath, base, out, finding] = process.argv.slice(2)
const { chromium } = require(pkg)

async function verify() {
  const token = process.env.FYP_BROWSER_TOKEN
  delete process.env.FYP_BROWSER_TOKEN
  assert(token, 'Missing disposable browser credential')
  const browser = await chromium.launch({ executablePath, headless: true })
  try {
    const page = await browser.newPage({ viewport: {width: 1440, height: 1000}, reducedMotion: 'reduce' })
    await page.addInitScript(value => sessionStorage.setItem('intriqo.access-token', value), token)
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
    await page.goto(base + '/findings/' + encodeURIComponent(finding))
    await page.getByText('Policy decisions', { exact: true }).waitFor()
    await page.getByRole('heading', { name: /^DENY/ }).first().waitFor()
    await page.screenshot({ path: join(out, 'policy-finding.png'), fullPage: true, animations: 'disabled' })
    console.log('Browser verified five classifications, read-only detail and persisted policy denial.')
  } finally {
    await browser.close()
  }
}

verify().catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
