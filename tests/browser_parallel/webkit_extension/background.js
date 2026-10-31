function report(message) {
  browser.runtime.sendNativeMessage("smartlb-fixture", message).catch(() => {});
}

const filter = { urls: ["http://127.0.0.1/*"] };
browser.webRequest.onHeadersReceived.addListener(details => {
  const headers = details.responseHeaders || [];
  const get = name => headers.find(header => header.name.toLowerCase() === name)?.value || null;
  report({ kind: "headers", url: details.url, status: details.statusCode,
    etag: get("etag"), length: get("content-length"),
    disposition: get("content-disposition"), encoding: get("content-encoding") });
}, filter, ["responseHeaders"]);
report({ kind: "ready" });
