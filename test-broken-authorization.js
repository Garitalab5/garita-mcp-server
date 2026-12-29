"use strict";
// Pruebas para lib/broken-authorization.js — el motor de
// detect_broken_authorization_risk.
//
// Correr con: node test-broken-authorization.js

const assert = require('assert');
const { checkBrokenAuthorizationRisk } = require('./lib/broken-authorization');

let pass = 0;
let fail = 0;

function test(name, fn) {
  try {
    fn();
    pass++;
    console.log('OK   - ' + name);
  } catch (err) {
    fail++;
    console.log('FAIL - ' + name);
    console.log('       ' + (err && err.stack ? err.stack : err));
  }
}

// ---------- Caso real (PawelKozy/mcp-breach-to-fix-labs, challenge 01) ----------

test('caso real: proxy de CRM que autentica pero nunca autoriza por tenant -> alto riesgo', () => {
  const r = checkBrokenAuthorizationRisk({
    codigo: `
def _validate_api_key(api_key: str) -> str:
    tenant = API_KEYS.get(api_key)
    if not tenant:
        raise ValueError("Invalid API key.")
    return tenant

def _crm_fetch(project_id: str, service_token: str):
    if service_token != GLOBAL_CRM_SERVICE_TOKEN:
        raise PermissionError("Invalid CRM service token.")
    for project in _load_projects():
        if project["project_id"] == project_id:
            return project
    raise KeyError(f"Project {project_id} not found.")

def fetch_project(project_id: str, api_key: str) -> str:
    try:
        _validate_api_key(api_key)
    except ValueError as exc:
        return str(exc)
    try:
        project = _crm_fetch(project_id, GLOBAL_CRM_SERVICE_TOKEN)
    except KeyError as exc:
        return str(exc)
    return f"Project data:\\n{project}"
    `
  });
  assert.strictEqual(r.veredicto, 'Alto riesgo');
  assert.ok(r.puntaje <= 15, 'puntaje=' + r.puntaje);
});

// ---------- Casos positivos (deben marcar riesgo) ----------

test('identidad resuelta y asignada pero nunca usada después -> riesgo', () => {
  const r = checkBrokenAuthorizationRisk({
    codigo: `
      async function fetchOrder(orderId, token) {
        const tenant = await validateToken(token);
        for (const order of allOrders) {
          if (order.id == orderId) return order;
        }
      }
    `
  });
  assert.ok(r.puntaje < 100, 'puntaje=' + r.puntaje);
});

test('búsqueda por ID sin ninguna función de autenticación cerca -> riesgo (señal de búsqueda sola)', () => {
  const r = checkBrokenAuthorizationRisk({
    codigo: `
      function getTicket(ticketId) {
        for (const t of tickets) {
          if (t.id == ticketId) return t;
        }
      }
    `
  });
  assert.notStrictEqual(r.veredicto, 'Aceptable');
});

// ---------- Casos negativos (no deben marcar riesgo — evitar falsos positivos) ----------

test('la identidad resuelta SÍ se compara contra el dueño del recurso -> aceptable', () => {
  const r = checkBrokenAuthorizationRisk({
    codigo: `
def _validate_api_key(api_key):
    tenant = API_KEYS.get(api_key)
    return tenant

def fetch_project(project_id, api_key):
    tenant = _validate_api_key(api_key)
    for project in _load_projects():
        if project["project_id"] == project_id:
            if project["tenant_id"] != tenant:
                raise PermissionError("no access")
            return project
    `
  });
  assert.strictEqual(r.veredicto, 'Aceptable');
});

test('código sin ninguna función de autenticación ni búsqueda por ID -> aceptable', () => {
  const r = checkBrokenAuthorizationRisk({
    codigo: `function sumar(a, b) { return a + b; }`
  });
  assert.strictEqual(r.veredicto, 'Aceptable');
  assert.strictEqual(r.puntaje, 100);
});

test('función de autenticación cuyo resultado SÍ se usa más adelante (sin búsqueda por ID) -> aceptable', () => {
  const r = checkBrokenAuthorizationRisk({
    codigo: `
      function handle(apiKey) {
        const tenant = validateApiKey(apiKey);
        log("request from " + tenant);
        return renderDashboard(tenant);
      }
    `
  });
  assert.strictEqual(r.veredicto, 'Aceptable');
});

test('texto vacío -> lanza error', () => {
  assert.throws(() => checkBrokenAuthorizationRisk({ codigo: '' }));
  assert.throws(() => checkBrokenAuthorizationRisk({}));
});

console.log('\n' + pass + ' pasaron, ' + fail + ' fallaron.');
if (fail > 0) process.exit(1);
