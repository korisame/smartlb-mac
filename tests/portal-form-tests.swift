import AppKit
import WebKit

@MainActor final class Fixture: NSObject, WKNavigationDelegate {
    let web = WKWebView(frame: NSRect(x: 0, y: 0, width: 800, height: 600))
    var loaded: CheckedContinuation<Void, Never>?
    override init() { super.init(); web.navigationDelegate = self }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { loaded?.resume(); loaded = nil }
    func load(_ body: String, url: String = "https://example.invalid/") async {
        await withCheckedContinuation { loaded = $0; web.loadHTMLString("<html><body>\(body)</body></html>", baseURL: URL(string: url)) }
    }
    func js(_ script: String, _ args: [String:Any] = [:]) async throws -> Any? {
        try await web.callAsyncJavaScript(script, arguments: args, in: nil, contentWorld: .defaultClient)
    }
    func inspect() async throws -> [String:Any] {
        try await js(PortalFormScript.inspectAndFill, ["profile":["fullName":"Example Guest","firstName":"Example","lastName":"Guest","email":"guest@example.invalid","phone":"+390000000000","phoneCountryCode":"+39","phoneNational":"0000000000"]]) as! [String:Any]
    }
}

@main struct PortalFormTests {
    @MainActor static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        Task { @MainActor in
            do { try await run(); exit(0) } catch { print("FAIL: \(error)"); exit(1) }
        }
        app.run()
    }
    @MainActor static func run() async throws {
        let f = Fixture()
        let email = "<input name='email' type='email' required>"
        let button = "<button type='submit'>Connect</button>"
        let form: (String) -> String = { "<form onsubmit='event.preventDefault()'>" + $0 + button + "</form>" }
        var count = 0
        func check(_ condition: Bool, _ name: String) throws {
            if !condition { throw NSError(domain: name, code: 1) }; count += 1; print("PASS \(name)")
        }
        await f.load(form(email + "<label><input required type='checkbox'>Accept terms and privacy</label>"))
        var r = try await f.inspect()
        try check(r["status"] as? String == "ready", "basic form ready")
        try check(try await f.js("return document.querySelector('input').value") as? String == "guest@example.invalid", "profile populated")
        _ = try await f.js("document.querySelector('button').addEventListener('click',()=>globalThis.clicked=true);return true")
        // Event listeners do not invalidate the structural review.
        let s = try await f.js(PortalFormScript.submitValidated,["actionToken":r["actionToken"]!]) as! [String:Any]
        try check(s["reason"] as? String == "submitted", "validated submission")
        try check(try await f.js("return globalThis.clicked === true") as? Bool == true, "button clicked")
        let replay = try await f.js(PortalFormScript.submitValidated,["actionToken":r["actionToken"]!]) as! [String:Any]
        try check(replay["reason"] as? String == "stale-plan", "one-use token")
        try check(try await f.inspect()["reason"] as? String == "already-submitted", "unchanged AJAX form not resubmitted")
        try check(!(r["actionSignature"] as? String ?? "").contains("guest@example.invalid"), "signature excludes profile values")
        _ = try await f.js("document.querySelector('form').insertAdjacentHTML('afterbegin','<input name=first_name>');return true")
        try check(try await f.inspect()["status"] as? String == "ready", "different AJAX step allowed")
        await f.load(form("<label><input type='checkbox' required>Condizioni e privacy</label>"))
        try check(try await f.inspect()["status"] as? String == "ready", "terms only")
        await f.load(form("<input type='checkbox' name='policy_accept' id='uc-logonForm-terms'><label for='uc-logonForm-terms'>I accept the Terms &amp; Conditions</label>"))
        try check(try await f.inspect()["status"] as? String == "ready", "Ucopia access terms ready")
        try check(try await f.js("return document.querySelector('[name=policy_accept]').checked") as? Bool == true, "Ucopia access terms accepted")
        await f.load("<button>Get online</button>")
        try check(try await f.inspect()["status"] as? String == "ready", "access button only")
        await f.load(form(email + "<label><input id='ad' type='checkbox' checked>Newsletter marketing</label>"))
        try check(try await f.inspect()["status"] as? String == "ready", "optional marketing allowed only cleared")
        try check(try await f.js("return document.querySelector('#ad').checked") as? Bool == false, "marketing cleared")
        let refused: [(String,String)] = [
          ("required marketing",form(email+"<label><input type='checkbox' required>Marketing</label>")),
          ("aria required marketing",form(email+"<label><input type='checkbox' aria-required='true'>Marketing</label>")),
          ("custom checkbox",form(email+"<div role='checkbox' aria-required='true'>Terms</div>")),
          ("bundled marketing",form(email+"<label><input type='checkbox'>Terms and marketing</label>")),
          ("OTP",form(email+"<input name='otp' required>")),
          ("password",form(email+"<input type='password'>")),
          ("unknown required",form(email+"<input name='room' required>")),
          ("unknown optional",form(email+"<input name='room'>")),
          ("unrelated country select",form(email+"<select name='country'><option value='39'>Italy</option></select>")),
          ("username distinct from name",form(email+"<input name='username' required>")),
          ("multiple forms",form(email)+form(email)),
          ("unsafe scheme","<form action='javascript:alert(1)'>"+email+button+"</form>"),
          ("purchase action","<form action='/buy'>"+email+button+"</form>"),
          ("purchase query action","<form action='/portal?action=register'>"+email+button+"</form>"),
          ("purchase button","<form>"+email+"<button>Buy</button></form>"),
          ("readonly missing",form(email+"<input name='fullName' required readonly>")),
          ("readonly invalid",form(email+"<input name='email2' type='email' value='invalid' required readonly>")),
          ("custom hidden consent",form(email+"<label><input style='display:none' type='checkbox' required>Marketing</label>")),
          ("captcha",form(email+"<div class='g-recaptcha'></div>"))
        ]
        for (name,html) in refused {
            await f.load(html)
            let rejected = try await f.inspect()
            try check(rejected["status"] as? String == "manual", name+" refused")
            try check(try await f.js("return document.querySelector('[name=email]').value") as? String == "", name+" no PII")
        }
        await f.load(form(email)); r = try await f.inspect()
        _ = try await f.js("document.querySelector('form').insertAdjacentHTML('beforeend', '<input required name=otp>');return true")
        let mutated = try await f.js(PortalFormScript.submitValidated,["actionToken":r["actionToken"]!]) as! [String:Any]
        try check(mutated["reason"] as? String == "stale-plan", "DOM mutation rejected")
        await f.load(form("<input name='first_name' required><input name='last_name' required>"))
        try check(try await f.inspect()["status"] as? String == "ready", "name components")
        await f.load(form("<input name='nome' required><input name='cognome' required>"))
        try check(try await f.inspect()["status"] as? String == "ready", "generic name with surname ready")
        try check(try await f.js("return document.querySelector('[name=nome]').value") as? String == "Example", "generic name uses first name when surname exists")
        await f.load(form("<input name='nome' required>"))
        _ = try await f.inspect()
        try check(try await f.js("return document.querySelector('[name=nome]').value") as? String == "Example Guest", "standalone name retains full name")
        await f.load(form("<input id='a' autocomplete='section-contact given-name' required><input id='b' autocomplete='family-name' required>"))
        try check(try await f.inspect()["status"] as? String == "ready", "autocomplete compound tokens")
        try check(try await f.js("return document.querySelector('#a').value + '|' + document.querySelector('#b').value") as? String == "Example|Guest", "autocomplete name components correct")
        await f.load(form("<select autocomplete='tel-country-code' required><option value=''>Choose</option><option value='39'>Italy +39</option><option value='44'>UK +44</option></select><input autocomplete='tel-national' required>"))
        try check(try await f.inspect()["status"] as? String == "ready", "split phone ready")
        try check(try await f.js("return document.querySelector('select').value") as? String == "39", "explicit phone country selected")
        try check(try await f.js("return document.querySelector('input').value") as? String == "0000000000", "national phone filled")
        await f.load(form(email+"<select autocomplete='tel-country-code'><option value='+39'>A</option><option value='39'>B</option></select>"))
        try check(try await f.inspect()["status"] as? String == "manual", "ambiguous phone country refused")
        try check(try await f.js("return document.querySelector('input').value") as? String == "", "ambiguous phone country no PII")
        await f.load(form("<input name='email' type='email'>"))
        try check(try await f.inspect()["status"] as? String == "ready", "known optional email accepted")
        await f.load("<form action='/next?session=synthetic-secret'>"+email+button+"</form>",url:"https://example.invalid/?token=synthetic-secret")
        let privateSignature = try await f.inspect()["actionSignature"] as? String ?? ""
        try check(!privateSignature.isEmpty && !privateSignature.contains("synthetic-secret"), "signature excludes URL query data")
        print("\(count) portal form checks passed; synthetic example.invalid fixtures only")
    }
}
