import time
from pathlib import Path
from playwright.sync_api import sync_playwright

artifact_dir = Path(r"C:\Users\redag\.gemini\antigravity\brain\8646f7df-761b-41af-b8b6-e41af6e94b3e")
shot_dag = artifact_dir / "streamlit_dag_verification.png"
shot_xai = artifact_dir / "streamlit_xai_verification.png"
shot_e01 = artifact_dir / "streamlit_e01_ez_tools.png"
shot_bench = artifact_dir / "streamlit_benchmarks.png"

with sync_playwright() as p:
    browser = p.chromium.launch(
        executable_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        headless=True,
    )
    context = browser.new_context(viewport={"width": 1600, "height": 1150})
    page = context.new_page()

    print("Navigating to http://localhost:8501...")
    page.goto("http://localhost:8501", timeout=60000, wait_until="networkidle")
    time.sleep(5)

    # 1. DAG View
    page.screenshot(path=str(shot_dag))
    print(f"[+] Captured DAG to {shot_dag}")

    # Tabs discovery
    tabs = page.locator("[role='tab']")
    print(f"Discovered {tabs.count()} tabs:")
    for i in range(tabs.count()):
        print(f"  Tab {i}: '{tabs.nth(i).inner_text()}'")

    # 2. XAI Tab (Index 1)
    if tabs.count() > 1:
        tabs.nth(1).click()
        time.sleep(3)
        page.screenshot(path=str(shot_xai))
        print(f"[+] Captured SHAP XAI to {shot_xai}")

    # 3. Benchmarks Tab (Index 5)
    if tabs.count() > 5:
        tabs.nth(5).click()
        time.sleep(3)
        page.screenshot(path=str(shot_bench))
        print(f"[+] Captured Benchmarks to {shot_bench}")

    # 4. E01, .MEM, EZ Tools Tab (Index 6)
    if tabs.count() > 6:
        tabs.nth(6).click()
        time.sleep(3)
        page.screenshot(path=str(shot_e01))
        print(f"[+] Captured E01 & EZ Tools to {shot_e01}")

    browser.close()
    print("All UI verification screenshots captured successfully!")
