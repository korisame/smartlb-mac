//! Portal DOM programs run only inside WebKit's isolated client world.
//! The UI and coordinator are Rust; these programs inspect third-party portal pages.
pub const ENGINE: &str = r########"    const norm = s => String(s || '').replace(/([a-z])([A-Z])/g,'$1 $2').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/[_-]+/g,' ').replace(/\s+/g,' ').trim();
    const visible = e => !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
    const label = e => norm([...(e.labels || [])].map(l=>l.innerText).join(' ') || e.getAttribute('aria-label') || String(e.getAttribute('aria-labelledby') || '').split(/\s+/).map(id=>document.getElementById(id)?.innerText || '').join(' ').trim() || e.placeholder || '');
    const shown = e => visible(e) || [...(e.labels || [])].some(visible);
    const required = e => e.required || e.getAttribute('aria-required') === 'true';
    const marketing = /\b(marketing|newsletter|promozion\w*|pubblicit\w*|commercial\w*|advertis\w*|offers|offerte|profilazione|profiling|third parties|terze parti|partners|partner|werbung|publicidad)\b/;
    const danger = /\b(pay|payment|buy|purchase|checkout|compra\w*|acquista\w*|paga\w*|abbon\w*|subscribe|subscription|register|registrati|registrazione|sign up|signup|create account|crea account|facebook|google|apple|oauth|download|scarica|install\w*)\b/;
    const challenge = /\b(password|passwd|passcode|otp|captcha|verification|verify code|codice|pin|credit card|carta|cvv|cvc|iban)\b/;
    const terms = /\b(terms|conditions|condizioni|termini|privacy|informativa|datenschutz|nutzungsbedingungen|bedingungen|condiciones|confidentialite)\b/;
    const accessTerms = /\b(terms|conditions|condizioni|termini|nutzungsbedingungen|bedingungen|condiciones)\b/;
    const positive = /^(connect|connect to (wi ?fi|internet)|connetti|connettiti|accedi|accesso|login|log in|naviga|accetta( le)? condizioni|accept( terms)?|continua|continue|get online|internet|start browsing|go online|connexion|se connecter|verbinden|conectar)$/;
    const safeURL = raw => { try { const u = new URL(raw, location.href); return ['http:','https:'].includes(u.protocol) && !u.username && !u.password; } catch { return false; } };
    function field(e) {
      const a = norm(String(e.autocomplete || '').trim().split(/\s+/).pop()), n = norm(e.name || e.id), l = label(e), t = norm(e.type);
      if (t === 'password' || challenge.test([a,n,l].join(' '))) return null;
      if (a === 'username' || /\b(user ?name|utente|account)\b/.test(n+' '+l)) return null;
      const aliases = {fullName:['name','full name','fullname','nome','nome completo','nome e cognome','nom complet','nombre completo','vollstandiger name'], firstName:['given name','first name','firstname','nome di battesimo','prenom','nombre','vorname'], lastName:['family name','last name','lastname','surname','cognome','nom','apellido','apellidos','nachname'],email:['email','e mail','email address','indirizzo email','courriel'],phone:['tel','phone','telephone','telefono','mobile','cellulare','telefon','phone number','numero di telefono']};
      const auto = {'name':'fullName','given name':'firstName','family name':'lastName','email':'email','tel':'phone','tel country code':'phoneCountryCode','tel national':'phoneNational'};
      if(auto[a]) return auto[a];
      if(t === 'email') return 'email'; if(t === 'tel') return 'phone';
      for(const [key, names] of Object.entries(aliases)) if(names.includes(l) || names.includes(n)) return key;
      return null;
    }
    function analyze() {
      if(!safeURL(location.href)) return {error:'unsupported-page-url'};
      if([...document.querySelectorAll('iframe')].some(visible)) return {error:'embedded-content'};
      if(document.querySelector('[class*="captcha"],[id*="captcha"],[data-sitekey]')) return {error:'captcha'};
      if([...document.querySelectorAll('[role=checkbox],[role=radio],[contenteditable=true]')].some(visible)) return {error:'custom-control'};
      const forms = [...document.forms].filter(f => visible(f) && [...f.elements].some(shown));
      if(forms.length > 1) return {error:'multiple-forms'};
      const form = forms[0] || null;
      const scope = form || document.body;
      if(!scope) return {error:'waiting'};
      const controls = [...(form ? form.elements : scope.querySelectorAll('input,select,textarea,button'))].filter(e=>e.type !== 'hidden' && shown(e));
      if(form && [...document.querySelectorAll('input,select,textarea')].some(e=>shown(e) && e.type !== 'hidden' && e.form !== form)) return {error:'unscoped-controls'};
      const fills = [], checks = [], clears = [];
      for(const e of controls) {
        const type = norm(e.type), text = label(e)+' '+norm(e.name)+' '+norm(e.id);
        if(e.disabled) { if(required(e)) return {error:'disabled-required-control'}; continue; }
        if(['submit','button','reset'].includes(type) || e.tagName === 'BUTTON') continue;
        if(type === 'password' || challenge.test(text)) return {error:'authentication-or-payment'};
        if(type === 'checkbox' || type === 'radio') {
          if(marketing.test(text)) { if(required(e) || terms.test(text)) return {error:'required-or-bundled-marketing'}; clears.push(e); continue; }
          if(type === 'radio') return {error:'ambiguous-radio'};
          if(accessTerms.test(text) || required(e) && terms.test(text)) checks.push(e);
          else if(required(e) || e.checked) return {error:'ambiguous-consent'};
          continue;
        }
        const key = field(e);
        if(!key) return {error:'unknown-control'};
        if(e.tagName === 'SELECT' && key === 'phoneCountryCode' && type === 'select one') {
          fills.push({e,key}); continue;
        }
        if(!['text','email','tel','search',''].includes(type) || e.tagName !== 'INPUT') return {error:'unsupported-control'};
        if(e.readOnly) { const probe=e.cloneNode(); probe.readOnly=false; probe.value=e.value; if(required(e) && (!e.value || !probe.checkValidity())) return {error:'readonly-required-control'}; continue; }
        fills.push({e,key});
      }
      if(controls.some(e=>field(e) === 'lastName')) for(const x of fills) {
        if(x.key === 'fullName' && ['name','nome'].includes(label(x.e) || norm(x.e.name || x.e.id))) x.key='firstName';
      }
      const buttons = [...scope.querySelectorAll('button,input[type=submit],input[type=button]')].filter(e => shown(e) && !e.disabled && e.type !== 'reset');
      const candidates = buttons.filter(e => {const text=norm(e.innerText || e.value || e.getAttribute('aria-label'));return positive.test(text) && !danger.test(text);});
      if(candidates.length !== 1) return {error:candidates.length ? 'ambiguous-submit' : 'no-safe-submit'};
      const button = candidates[0];
      const action = button.getAttribute('formaction') || (form && form.getAttribute('action')) || location.href;
      if(!safeURL(action)) return {error:'unsafe-action'};
      const actionURL = new URL(action,location.href);
      let actionText;
      try { actionText=decodeURIComponent(actionURL.pathname)+' '+[...actionURL.searchParams.values()].join(' '); } catch { return {error:'unsafe-action'}; }
      if(danger.test(norm(actionText))) return {error:'unsafe-action'};
      if(form && (button.form !== form || form.target && form.target !== '_self' || button.formTarget && button.formTarget !== '_self' || form.noValidate || button.formNoValidate)) return {error:'unsafe-form'};
      if(!form && (fills.length || controls.some(e=>!['checkbox','button','submit'].includes(e.type)))) return {error:'unscoped-controls'};
      const pageURL = new URL(location.href);
      // Semantic structure only: never include field values, URL queries or profile data.
      const signature = JSON.stringify([pageURL.origin,pageURL.pathname,actionURL.origin,actionURL.pathname,
        norm(button.getAttribute('formmethod') || form?.method || 'get'),
        controls.map(e=>[norm(e.name),norm(e.type),label(e)]),norm(button.innerText || button.value || button.getAttribute('aria-label'))]);
      return {form,button,fills,checks,clears,signature};
    }
    const fingerprint = () => JSON.stringify([location.href,document.body && document.body.outerHTML,[...document.querySelectorAll('input,select,textarea,button')].map(e=>[e.value,e.checked,e.disabled,e.required,e.readOnly])]);
    const result = reason => ({status:reason === 'waiting' ? 'waiting':'manual',reason});
    "########;
pub fn inspect() -> String {
    format!("{}\n{}", ENGINE, INSPECT)
}
pub fn submit() -> String {
    format!("{}\n{}", ENGINE, SUBMIT)
}
const INSPECT: &str = r########"    delete globalThis.__smartLBPortalPlan;
    const p = analyze();
    if(p.error) return result(p.error);
    globalThis.__smartLBSubmittedSignatures ||= new Set();
    if(globalThis.__smartLBSubmittedSignatures.has(p.signature)) return result('already-submitted');
    for(const {e,key} of p.fills) if(required(e) && !String(profile[key] || '').trim()) return result('missing-profile-field');
    const selectedOptions = new Map();
    for(const {e,key} of p.fills) if(e.tagName === 'SELECT') {
      const code=String(profile[key] || '').trim();
      if(!/^\+?[0-9]{1,4}$/.test(code)) return result('missing-phone-country-code');
      const options=[...e.options].filter(o=>!o.disabled && !o.parentElement.disabled && /^\+?[0-9]{1,4}$/.test(o.value.trim()) && o.value.trim().replace(/^\+/,'') === code.replace(/^\+/,''));
      if(options.length !== 1) return result('ambiguous-phone-country-code');
      selectedOptions.set(e,options[0].value);
    }
    // Complete page review happens above; no personal value is written before this point.
    for(const e of p.clears) e.checked = false;
    for(const e of p.checks) e.checked = true;
    for(const {e,key} of p.fills) {
      const value = String(profile[key] || '').trim();
      if(e.tagName === 'SELECT') Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(e,selectedOptions.get(e));
      else if(value) Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,value);
    }
    for(const e of [...p.clears,...p.checks,...p.fills.map(x=>x.e)]) {
      e.dispatchEvent(new Event('input',{bubbles:true}));
      e.dispatchEvent(new Event('change',{bubbles:true}));
    }
    const reviewed = analyze();
    if(reviewed.error) return result(reviewed.error);
    if(p.form && !p.form.checkValidity()) return result('invalid-form');
    const token = String(Date.now())+'-'+Math.random().toString(36).slice(2);
    globalThis.__smartLBPortalPlan = {token, fingerprint:fingerprint(), button:p.button, form:p.form,signature:p.signature};
    return {status:'ready',reason:'reviewed',actionToken:token,actionSignature:p.signature};
    "########;
const SUBMIT: &str = r########"    const saved = globalThis.__smartLBPortalPlan;
    delete globalThis.__smartLBPortalPlan;
    if(!saved || saved.token !== actionToken || saved.fingerprint !== fingerprint()) return result('stale-plan');
    const p = analyze();
    if(p.error) return result(p.error);
    globalThis.__smartLBSubmittedSignatures ||= new Set();
    if(globalThis.__smartLBSubmittedSignatures.has(p.signature)) return result('already-submitted');
    if(p.signature !== saved.signature) return result('changed-plan');
    if(p.button !== saved.button || p.form !== saved.form || p.clears.some(e=>e.checked) || p.checks.some(e=>!e.checked)) return result('changed-plan');
    if(p.form && !p.form.checkValidity()) return result('invalid-form');
    globalThis.__smartLBSubmittedSignatures.add(p.signature);
    p.button.click();
    return {status:'waiting',reason:'submitted'};
    "########;
