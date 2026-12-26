# Portal Validator browser companion

The companion checks one view in a browser you control. It can send a summary directly to a paired Portal Validator tab in the same browser profile. You initiate each check. There is no server upload, scanner job, stored history or automatic coverage credit.

## Check a page and send it to the dashboard

1. Install the extension in the browser that contains the page. Use it only on sites you are authorized to check.
2. In a separate tab of the same regular profile, sign in to your trusted Portal Validator dashboard. Open **Import a browser observation** and select **Enable pairing in this tab**. Leave this tab open.
3. Within two minutes, open the **Portal Validator** extension on the dashboard. Verify the displayed origin, including the port. Select **Pair this dashboard** only if it is the correct destination.
4. Switch to the authorized page and wait for the content to finish loading. Complete any permitted sign-in yourself. Open the companion. Optionally enter a visible CSS selector specific to this view, such as `main [data-ready]`. Keep **Include the HTTPS hostname** off unless you intend to share the site name. Confirm the destination alongside **Send this check**.
5. Select **Validate this tab**. The popup confirms receipt only after the paired tab accepts the observation. Return to the dashboard to see the latest result. Use **Clear observation** to remove it.

Uncheck **Send this check** for a local-only observation. Use **Disconnect dashboard** in the extension or **Disconnect companion** in the dashboard to revoke delivery. The pairing lasts up to 30 minutes. Closing or refreshing the dashboard invalidates it. If the popup still lists an old destination, disconnect it there and pair again. Failed delivery never retries automatically.

### Local file option

The original offline workflow remains available without pairing. Select **Review local JSON** and **Save observation JSON** in the popup. In **Import a browser observation**, choose that file. A saved file is separate from the in-memory observation and must be deleted separately. Never share a cookie, password, login code, HAR, private URL or browser profile.

## Install and build

Chromium-based browsers can load the `companion` directory directly when local policy permits unpacked extensions. In Chrome, Edge or Brave, open the browser's Extensions page, enable **Developer mode**, then choose **Load unpacked**. Reload a previously installed unpacked extension to pick up changes and review the added storage permission.

Build clean, unsigned inputs for all three extension targets from the repository root. Select a new output directory outside this source directory.

```sh
python scripts/package_companion.py --output ../pv-companion-build
```

Only five runtime files go into each target directory and ZIP. The script does not sign, publish, install or modify a browser profile.

| Directory | Usage and verification boundary |
|---|---|
| `chromium` | Unpacked Manifest V3 input. Windows Chrome, Edge, Brave and Chromium plus WSL Chromium were exercised with temporary profiles. Opera and Vivaldi have no verification result here. |
| `firefox` | In Firefox, visit `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on**, then select the generated manifest. The Firefox build also provides Alt+Shift+P as a toolbar action. The temporary installation and automatic delivery were tested in Playwright-distributed Firefox 162.0.1 on WSL using a private Xvfb display. Store distribution, permanent installation and stock desktop Firefox are unverified. |
| `safari` | Safari WebExtension input only. On a Mac with Xcode, use Apple's [Safari web extension packager](https://developer.apple.com/documentation/safariservices/packaging-a-web-extension-for-safari) with `xcrun safari-web-extension-packager ../pv-companion-build/safari`. Review warnings, set app identity and signing, build and enable the extension, then validate both grants and the actual handoff on the intended version. No Safari app, signature or compatibility result was produced here. |

Browser policies may disable extensions, restrict individual pages or revoke tab permissions. A missing API or permission leaves automatic delivery unavailable. A successful WebKit benchmark alone cannot qualify Safari or its extension.

## Privacy and security limits

- The manifest requests `activeTab`, `scripting` and `storage`. The popup uses a [temporary tab grant](https://developer.chrome.com/docs/extensions/develop/concepts/activeTab) and [session-only storage](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/storage/session) for the destination ID, origin, nonce and expiry. It never stores the source, observation, selector or credentials. It has no persistent site access, background worker, network destination or HTTP client.
- Pairing is available on a top-level dashboard at the root path over HTTPS or HTTP loopback. Do not pair on a shared or untrusted site. The extension relies on the operator checking the origin. A webpage can imitate a dashboard. Pairing does not attest to the site or the identity of a visitor.
- A 128-bit single-use pairing challenge and a document-bound receiver prevent automatic delivery to another tab or a reloaded page. Rejecting an expired, stale, replayed, oversized or malformed event leaves earlier observations unchanged. The dashboard uses text-only rendering, treats observations as untrusted and never changes the server report. Private browsing is excluded from automatic delivery.
- The dashboard and scripts running at its trusted origin can read the received summary. The hostname is optional. The result excludes paths, query strings, fragments, page titles, page text, form values, cookies, headers and selectors. The file importer accepts the original five-field result and aggregate snapshots up to 1 KiB.
- The extension does not log in, bypass a challenge, make requests, click links or replay traffic. Resource and link observations can describe an access screen. A positive marker alone cannot establish application health or a successful sign-in.

## What a measurement means

- A selector matches a rendered top-level element. It may be offscreen or obscured. An inaccessible frame, shadow tree, missing selector or page still loading can make the result inconclusive. Without a selector, the check looks for rendered text. A detected challenge, login prompt, error or busy state can take precedence.
- Rendered HTTP(S) anchors are counted without testing their destinations. Resource Timing is a bounded document buffer that can include cache hits and earlier SPA views. Fetch/XHR counts indicate the initiator. Hidden or absent response codes stay unknown.
- First byte, DOM ready and load are milliseconds from navigation. Navigation status and timings are unavailable when the current URL differs from the navigation entry. The extension cannot recover earlier JavaScript errors or response headers such as `cf-mitigated`. Use an authorized instrumented scan for those checks.

## Run local regressions

Run `python -m pytest -q tests/test_companion.py tests/test_companion_packages.py`. The default uses full Playwright Chromium. Set `PV_COMPANION_CHANNEL` to `chrome`, `msedge` or `brave` for branded browsers. Brave needs `PV_BRAVE_EXECUTABLE`. To test a separate full Chromium build, use `PV_COMPANION_CHROMIUM_EXECUTABLE`. Set `PV_COMPANION_EVIDENCE` to a separate directory for sanitized reports and screenshots. The Chromium harness opens the popup HTML in a background tab and triggers the real extension grant over Playwright's private pipe.

On Linux with Firefox supporting WebDriver BiDi temporary extension installation, `websockets>=15`, Xvfb, Xauth, XTest and GTK 3, run `python tests/companion_firefox.py --firefox /absolute/path/to/firefox --output /new/result/directory`. The test creates a throwaway Firefox profile and private X server. It uses the visible extension toolbar, a controlled loopback sign-in and dynamically loaded API data. The dashboard serves the real static application with stubbed bootstrap requests. Only the local fixture receives test credentials.
