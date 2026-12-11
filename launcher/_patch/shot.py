import sys, asyncio
from playwright.async_api import async_playwright

JOB = sys.argv[1] if len(sys.argv) > 1 else 'zz-selftest'
OUT = sys.argv[2] if len(sys.argv) > 2 else str(__import__('pathlib').Path(__file__).resolve().parent / '_shot.png')

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch()
        pg = await b.new_page(viewport={'width': 1440, 'height': 1000})
        await pg.goto('http://127.0.0.1:18080/', wait_until='networkidle')
        await pg.wait_for_timeout(1200)
        # 打开任务详情
        await pg.evaluate(f"openDetail('{JOB}')")
        await pg.wait_for_timeout(1500)
        await pg.screenshot(path=OUT, full_page=False)
        print('saved', OUT)
        # 顺便把步骤状态读出来核对
        txt = await pg.evaluate("document.querySelector('#mSteps') ? document.querySelector('#mSteps').innerText : ''")
        print('--- mSteps ---')
        print(txt[:800])
        await b.close()

asyncio.run(main())
