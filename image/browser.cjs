const { chromium } = require('playwright');
(async () => {
    const browser = await chromium.launch();
    try {
        const page = await browser.newPage();
        await page.setContent('<button onclick="this.textContent=\'ready\'">start</button>');
        await page.getByRole('button', {name: 'start'}).click();
        await page.getByRole('button', {name: 'ready'}).waitFor({ timeout: 5000 });
        console.log('Playwright Chromium interaction passed');
    } finally {
        await browser.close();
    }
})().catch(error => { console.error(error.message); process.exitCode = 1; });
