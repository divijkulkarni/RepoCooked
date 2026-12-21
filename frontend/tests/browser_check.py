"""Optional real-browser check for the standalone workspace. Requires Python Playwright + Chromium."""
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright

with TemporaryDirectory() as temp, sync_playwright() as p:
    browser = p.chromium.launch()
    for width in [390,1280]:
        page=browser.new_page(viewport={"width":width,"height":840},accept_downloads=True)
        errors=[]
        page.on("pageerror",lambda e:errors.append(str(e)))
        page.goto((Path(__file__).resolve().parents[1]/"public/review/index.html").as_uri())
        page.get_by_text("Try illustrative data").click()
        page.get_by_label("Assigned to").fill("Reviewer")
        page.get_by_label("Review notes").fill("Verify release notes")
        page.get_by_label("Decision",exact=True).select_option("Resolved")
        with page.expect_download() as saved:
            page.locator("#save").click()
        output=Path(temp)/"saved.json"
        saved.value.save_as(output)
        page.locator("#close").click()
        page.locator("#upload").set_input_files(output)
        page.get_by_label("Review notes").wait_for()
        assert page.get_by_label("Review notes").input_value()=="Verify release notes"
        assert page.get_by_label("Assigned to").input_value()=="Reviewer"
        assert page.get_by_label("Decision",exact=True).input_value()=="Resolved"
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        with page.expect_download() as exported:
            page.locator("#csv").click()
        csv=Path(temp)/"list.csv"
        exported.value.save_as(csv)
        assert "Verify release notes" in csv.read_text(encoding="utf-8-sig")
        assert not errors,errors
        page.close()
    browser.close()
print("Offline review browser checks passed.")
