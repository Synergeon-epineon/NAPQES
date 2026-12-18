// Drop-in loader. Add to an existing portal page:
//
//   <script type="module" src="/shield/loader.js" integrity="sha384-..." crossorigin
//     data-napqes-policy="/.well-known/napqes-policy.bin"
//     data-napqes-gateway="/napqes/v1"
//     data-napqes-roots="<hex>,<hex>,<hex>"
//     data-napqes-threshold="2"></script>
//
//   <form data-napqes-route="login"> ... </form>
//
// Forms with data-napqes-route lose their plaintext `action`; JS submits only
// by sealing. Security-relevant values (roots, threshold) belong in the
// SRI-pinned script tag, never in config that the page body can rewrite.
import init, * as wasm from './napqes.js';
import { createShield, localStorageGenStore } from './shield.js';

const script = document.querySelector('script[data-napqes-roots]');
if (!script) throw new Error('napqes-shield: missing data-napqes-roots');

await init({ module_or_path: new URL('./napqes_bg.wasm', import.meta.url) });

const shield = createShield({
  wasm,
  roots: script.dataset.napqesRoots.split(',').map((s) => s.trim()),
  threshold: Number(script.dataset.napqesThreshold || '1'),
  policyUrl: script.dataset.napqesPolicy || '/.well-known/napqes-policy.bin',
  gatewayBase: script.dataset.napqesGateway || '/napqes/v1',
  genStore: localStorageGenStore(),
});

function show(form, text, ok) {
  let box = form.querySelector('[data-napqes-status]');
  if (!box) {
    box = document.createElement('p');
    box.setAttribute('data-napqes-status', '');
    box.setAttribute('role', 'status');
    form.append(box);
  }
  box.textContent = text;
  box.dataset.ok = ok ? 'true' : 'false';
}

const ready = shield.ready().catch((e) => e);
for (const form of document.querySelectorAll('form[data-napqes-route]')) {
  // No plaintext path while the policy is not verified: block until ready.
  form.addEventListener('submit', (ev) => { if (!shield.status().ready) ev.preventDefault(); }, true);
  shield.protectForm(form, form.dataset.napqesRoute, ({ response, error }) => {
    if (error) return show(form, `Cannot submit securely (code: ${error.code || 'error'})`, false);
    show(form, response.ok ? 'Submitted securely.' : `Rejected (HTTP ${response.status})`, response.ok);
    form.dispatchEvent(new CustomEvent('napqes:result', { detail: { status: response.status } }));
  });
}
const r = await ready;
if (r instanceof Error) {
  for (const form of document.querySelectorAll('form[data-napqes-route]')) {
    show(form, `Secure submission unavailable (code: ${r.code || 'error'})`, false);
  }
}
window.NapqesShield = Object.freeze({ ready: shield.ready, status: shield.status, submit: shield.submit, suiteInUse: shield.suiteInUse });
