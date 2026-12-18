"""Print DefectDojo's native Report Builder output for all configured Tests."""

import html
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright
from urllib.parse import urlsplit


def widget(kind, **fields):
    return {
            kind: [{ "name": key, "value": str(value) } for key, value in
                   fields.items()]
    }


def main():
    base = os.environ["DOJO_URL"].rstrip("/")
    pipeline = os.environ["CI_PIPELINE_ID"]
    commit = os.environ["CI_COMMIT_SHA"]
    directory = Path(".local/reports/defectdojo")
    receipt = json.loads((directory / "import-results.json").read_text())
    config = json.loads(Path("config/defectdojo.json").read_text())
    if (receipt["pipeline"] != pipeline or receipt["commit"] != commit
            or sorted(row["test"] for row in receipt["imports"]) != sorted(
                    row["test"] for row in config
            )):
        raise RuntimeError("Expected the complete import receipt from this pipeline")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--disable-dev-shm-usage"])
        context = browser.new_context()
        # Report Builder uses a web session; the import API token cannot log in here.
        page = context.new_page()
        try:
            page.goto(base + "/login")
            page.locator('input[name="username"]').fill(
                    os.environ["DOJO_REPORT_USERNAME"]
            )
            page.locator('input[name="password"]').fill(
                    os.environ["DOJO_REPORT_PASSWORD"]
            )
            page.locator('button[type="submit"], input[type="submit"]').click()
            page.wait_for_url("**/dashboard", timeout=30000)
        except Exception:
            # Browser call logs must never expose a filled password.
            raise RuntimeError(
                    "Dojo report login failed; check CI credentials"
            ) from None

        def get_json(path):
            response = context.request.get(base + "/api/v2/" + path, timeout=60000)
            if not response.ok:
                raise RuntimeError(
                        f"Report data request failed: HTTP {response.status}"
                )
            return response.json()

        def check_builds():
            for item in config:
                test = get_json(f'tests/{item["test"]}/')
                if test["build_id"] != pipeline or test["commit_hash"] != commit:
                    raise RuntimeError(
                            "Dojo Tests belong to another pipeline; retry import and export together"
                    )

        check_builds()
        expected = []
        for item in config:
            ids = []
            offset = 0
            while True:
                result = get_json(
                        f'findings/?test={item["test"]}&limit=1000&offset={offset}'
                )
                ids.extend(row["id"] for row in result["results"])
                if not result["next"]:
                    break
                offset += len(result["results"])
            expected.append({ "test": item["test"], "finding_ids": sorted(ids) })

        widgets = [
                widget(
                        "report-options", report_type="HTML",
                        report_name="DevSecOps scan results",
                        include_finding_notes="1", include_finding_images="0"
                ),
                widget(
                        "cover-page", heading="DevSecOps scan results",
                        sub_heading="Juice Shop and WebGoat: Secrets / SAST / SCA / Container / DAST",
                        meta_info=f"Pipeline {pipeline} | Commit {commit}"
                ),
                widget(
                        "custom-content", heading="Report scope", hidden_content=(
                                f"<p>Native DefectDojo report of all findings in the {len(config)} CI Tests, including unverified findings. "
                                "Scanner findings require review. Automatic closure is disabled: previous findings can remain. "
                                "This is the accumulated Dojo state after the stated pipeline, not a certification conclusion.</p>")
                ),
        ]
        for item in config:
            widgets.extend(
                    [
                            widget("page-break"),
                            widget(
                                    "custom-content",
                                    heading=f'{item["product"]} / {item["title"]}',
                                    hidden_content=f'<p>DefectDojo Test {item["test"]}</p>'
                            ),
                            widget(
                                    "finding-list", test=item["test"],
                                    o="numerical_severity"
                            ),
                    ]
            )
        csrf = next(
                cookie["value"] for cookie in context.cookies() if
                cookie["name"] == "csrftoken"
        )
        report = context.request.post(
                base + "/reports/custom", form={
                        "csrfmiddlewaretoken": csrf, "json": json.dumps(widgets),
                }, headers={ "Referer": base + "/reports/builder" }, timeout=180000
                )
        if not report.ok or "/login" in report.url:
            raise RuntimeError(f"Native report generation failed: HTTP {report.status}")

        # Render at Dojo's URL so its native CSS/fonts resolve. Block external assets.
        report_html = report.text()

        def serve(route):
            if route.request.is_navigation_request():
                route.fulfill(status=200, content_type="text/html", body=report_html)
            elif urlsplit(route.request.url).netloc == urlsplit(base).netloc:
                route.continue_()
            else:
                route.abort()

        page.route("**/*", serve)
        page.goto(base + "/reports/custom", wait_until="networkidle", timeout=180000)
        page.evaluate("document.fonts.ready")
        sections = page.locator(".finding_list_content")
        if sections.count() != len(config):
            raise RuntimeError(f"The native report did not render all {len(config)} Tests")
        for i, item in enumerate(expected):
            ids = sections.nth(i).locator(
                    'table#heading tr:last-child td:last-child'
            ).all_text_contents()
            if sorted(int(value.strip()) for value in ids) != item["finding_ids"]:
                raise RuntimeError(
                        f'Native report omitted or added findings in Test {item["test"]}'
                )
        check_builds()
        page.add_style_tag(
                content="""
            @media print {
                body { font-family: Arial, sans-serif; font-size: 9.5pt; line-height: 1.25; }
                .container { max-width: 100%; width: 100%; }
                pre { white-space: pre-wrap; font-family: inherit; font-size: 9pt; }
                pre, a, td { overflow-wrap: anywhere; }
                td, th, .severity { white-space: normal; }
                .severity { display: inline-block; padding: 2px; }
                p { margin-top: 4px; margin-bottom: 4px; }
                .table-responsive { overflow: visible; }
                table { width: 100%; table-layout: fixed; font-size: 7pt; }
                th, td { padding: 3px; }
                h1, h4, h5, h6 { break-after: avoid; }
                h1 { font-size: 18pt; }
            }
        """
        )
        pdf = directory / "final-report.pdf"
        page.pdf(
                path=str(pdf), format="A4", print_background=True, tagged=True,
                outline=True,
                margin={
                        "top": "15mm", "bottom": "15mm", "left": "12mm", "right": "12mm"
                },
                display_header_footer=True, header_template="<span></span>",
                footer_template='<div style="font-size:8px;width:100%;text-align:center">'
                                + html.escape(f"Pipeline {pipeline}")
                                + ' | <span class="pageNumber"></span> / <span class="totalPages"></span></div>'
        )
        browser.close()
    manifest = {
            "pipeline": pipeline, "commit": commit, "tests": expected,
            "findings": sum(len(item["finding_ids"]) for item in expected),
            "bytes": pdf.stat().st_size
    }
    (directory / "pdf-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(
            f'PDF OK: {len(expected)} Tests, {manifest["findings"]} findings, {manifest["bytes"]} bytes'
    )


if __name__ == "__main__":
    main()
