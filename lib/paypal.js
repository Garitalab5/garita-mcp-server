// lib/paypal.js — integración con la API REST de PayPal (Orders v2) para
// comprar créditos de Garita Labs con PayPal, como alternativa a CoinGate
// (lib/coingate.js). Mismo patrón: credenciales SIEMPRE por variables de
// entorno (PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET, PAYPAL_ENV), nunca
// escritas en el código ni en el sitio web.
//
// Flujo (lo que PayPal llama el "Standard flow" con experience_context,
// vigente en su documentación oficial a 2026 — sin usar su SDK de
// JavaScript, todo desde el servidor):
//   1. getAccessToken()  — OAuth2 client_credentials contra /v1/oauth2/token.
//   2. createOrder()     — POST /v2/checkout/orders. Devuelve un link con
//      rel "payer-action" (o "approve" como respaldo en respuestas más
//      simples) al que se redirige al comprador.
//   3. El comprador aprueba el pago en paypal.com y PayPal lo manda de
//      vuelta a `return_url` con ?token=ORDER_ID&PayerID=...
//   4. captureOrder(orderId) — POST /v2/checkout/orders/{id}/capture.
//      Si devuelve status "COMPLETED", el pago ya es real y se puede
//      acreditar (ver creditOrderIfPaid en server.js, reutilizado tal cual
//      de CoinGate — esa función ya es agnóstica del proveedor de pago).

const PAYPAL_ENV = (process.env.PAYPAL_ENV || 'sandbox').toLowerCase();
const PAYPAL_BASE_URL = PAYPAL_ENV === 'live'
  ? 'https://api-m.paypal.com'
  : 'https://api-m.sandbox.paypal.com';
const PAYPAL_CLIENT_ID = process.env.PAYPAL_CLIENT_ID;
const PAYPAL_CLIENT_SECRET = process.env.PAYPAL_CLIENT_SECRET;

// Mismos paquetes/precios que CoinGate (lib/coingate.js es la única fuente
// de verdad de precios: un crédito cuesta lo mismo pagues como pagues).
const { CREDIT_PACKS } = require('./coingate');

// Cache simple del token de acceso en memoria del proceso — PayPal los da
// con ~9 horas de vida (expires_in en segundos); pedir uno nuevo en cada
// llamada sería lento e innecesario. Se renueva solo si falta menos de 30s.
let cachedToken = null;
let cachedTokenExpiresAt = 0;

async function getAccessToken() {
  const now = Date.now();
  if (cachedToken && now < cachedTokenExpiresAt - 30000) {
    return cachedToken;
  }
  if (!PAYPAL_CLIENT_ID || !PAYPAL_CLIENT_SECRET) {
    throw new Error('Falta configurar PAYPAL_CLIENT_ID / PAYPAL_CLIENT_SECRET en las variables de entorno.');
  }

  const basicAuth = Buffer.from(PAYPAL_CLIENT_ID + ':' + PAYPAL_CLIENT_SECRET).toString('base64');
  const resp = await fetch(PAYPAL_BASE_URL + '/v1/oauth2/token', {
    method: 'POST',
    headers: {
      'Authorization': 'Basic ' + basicAuth,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: 'grant_type=client_credentials'
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.access_token) {
    throw new Error('No se pudo autenticar con PayPal (' + resp.status + '): ' + (data.error_description || data.error || 'respuesta inesperada'));
  }
  cachedToken = data.access_token;
  cachedTokenExpiresAt = now + (Number(data.expires_in) || 0) * 1000;
  return cachedToken;
}

// Crea una orden de pago en PayPal para un paquete de créditos y devuelve
// el link al que hay que mandar al comprador para que apruebe el pago.
async function createOrder({ pack, returnUrl, cancelUrl }) {
  const packConfig = CREDIT_PACKS[pack];
  if (!packConfig) {
    throw new Error('Paquete de créditos desconocido: "' + pack + '". Opciones: ' + Object.keys(CREDIT_PACKS).join(', '));
  }
  if (!returnUrl || !cancelUrl) {
    throw new Error('Faltan returnUrl/cancelUrl para crear la orden en PayPal.');
  }

  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v2/checkout/orders', {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + token,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      intent: 'CAPTURE',
      purchase_units: [{
        description: 'Garita Labs — paquete ' + pack + ' (' + packConfig.label + ')',
        amount: {
          currency_code: packConfig.price_currency,
          value: String(packConfig.price_amount)
        }
      }],
      payment_source: {
        paypal: {
          experience_context: {
            payment_method_preference: 'IMMEDIATE_PAYMENT_REQUIRED',
            brand_name: 'Garita Labs',
            locale: 'es-CO',
            landing_page: 'LOGIN',
            shipping_preference: 'NO_SHIPPING',
            user_action: 'PAY_NOW',
            return_url: returnUrl,
            cancel_url: cancelUrl
          }
        }
      }
    })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.id) {
    throw new Error('No se pudo crear la orden en PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data.details || data)));
  }

  const links = data.links || [];
  const approveLink = links.find(l => l.rel === 'payer-action') || links.find(l => l.rel === 'approve');
  if (!approveLink) {
    throw new Error('PayPal no devolvió un link de aprobación para la orden ' + data.id + '.');
  }

  return { packConfig, payment_url: approveLink.href, paypalOrderId: data.id };
}

// Captura (cobra de verdad) una orden ya aprobada por el comprador. Si
// PayPal responde algo distinto de 201/200 con status "COMPLETED", el pago
// todavía no es real (puede estar pendiente, o el comprador nunca llegó a
// aprobar) y no hay que acreditar nada.
async function captureOrder(paypalOrderId) {
  if (!paypalOrderId) throw new Error('Falta el ID de la orden de PayPal a capturar.');
  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v2/checkout/orders/' + encodeURIComponent(paypalOrderId) + '/capture', {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + token,
      'Content-Type': 'application/json'
    }
  });
  const data = await resp.json().catch(() => ({}));
  // PayPal devuelve 422 ORDER_ALREADY_CAPTURED si se llama dos veces — no es
  // un error real para nuestro flujo (idempotente: el llamador decide qué
  // hacer mirando data.status / data.name).
  if (!resp.ok && data.name !== 'UNPROCESSABLE_ENTITY') {
    throw new Error('No se pudo capturar el pago en PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data.details || data)));
  }
  return data; // data.status === 'COMPLETED' es la señal de pago real confirmado
}

// ============================================================================
// Suscripciones (PayPal Billing Subscriptions API) — cobro MENSUAL recurrente
// para los paquetes "superagente" de Vigía (chico/mediano), a diferencia de
// todo lo de arriba (Orders v2) que es compra de créditos de una sola vez.
//
// A diferencia de una Order, una suscripción no se crea "al vuelo" por cada
// compra: primero hay que crear UN producto y UN plan por paquete (una sola
// vez, con scripts/crear-planes-paypal.js) y guardar el plan_id resultante
// en las variables de entorno PAYPAL_PLAN_ID_CHICO / PAYPAL_PLAN_ID_MEDIANO.
// Desde ahí, cada cliente que se suscribe solo crea una Subscription que
// apunta a ese plan ya existente — por eso createProduct/createPlan viven
// aquí (se reusa getAccessToken) pero NO se llaman desde ninguna ruta del
// servidor, solo desde el script de configuración.
// ============================================================================

const PAYPAL_WEBHOOK_ID = process.env.PAYPAL_WEBHOOK_ID;

// Crea el producto "Garita Labs — Vigía" en el catálogo de PayPal. Se llama
// UNA sola vez (scripts/crear-planes-paypal.js), no desde el servidor.
async function createProduct({ name, description }) {
  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v1/catalogs/products', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, description, type: 'SERVICE', category: 'SOFTWARE' })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.id) {
    throw new Error('No se pudo crear el producto en PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data)));
  }
  return data; // data.id es el product_id (PROD-...)
}

// Crea un plan de cobro mensual fijo para un paquete (chico o mediano — NO
// para grande, que se vende a la medida y no tiene precio fijo). Se llama
// UNA sola vez por paquete, igual que createProduct.
async function createPlan({ productId, pack, nombre, precio_amount, precio_currency }) {
  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v1/billing/plans', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', 'Prefer': 'return=representation' },
    body: JSON.stringify({
      product_id: productId,
      name: 'Garita Labs — Paquete ' + nombre,
      description: 'Suscripción mensual al paquete ' + nombre + ' de Vigía (Garita Labs).',
      status: 'ACTIVE',
      billing_cycles: [{
        frequency: { interval_unit: 'MONTH', interval_count: 1 },
        tenure_type: 'REGULAR',
        sequence: 1,
        total_cycles: 0, // 0 = se renueva indefinidamente hasta que se cancele
        pricing_scheme: {
          fixed_price: { value: String(precio_amount), currency_code: precio_currency }
        }
      }],
      payment_preferences: {
        auto_bill_outstanding: true,
        payment_failure_threshold: 2,
        setup_fee_failure_action: 'CANCEL'
      }
    })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.id) {
    throw new Error('No se pudo crear el plan "' + pack + '" en PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data)));
  }
  return data; // data.id es el plan_id (P-...)
}

// Crea la suscripción real para un comprador concreto, a partir de un
// plan_id ya existente (de PAYPAL_PLAN_ID_CHICO / _MEDIANO). Devuelve el
// link de aprobación, igual que createOrder.
async function createSubscription({ planId, returnUrl, cancelUrl, customId }) {
  if (!planId) throw new Error('Falta planId para crear la suscripción.');
  if (!returnUrl || !cancelUrl) throw new Error('Faltan returnUrl/cancelUrl para crear la suscripción.');
  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v1/billing/subscriptions', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', 'Prefer': 'return=representation' },
    body: JSON.stringify({
      plan_id: planId,
      custom_id: customId, // usamos esto para llevar la apiKey del cliente de vuelta
      application_context: {
        brand_name: 'Garita Labs',
        locale: 'es-CO',
        shipping_preference: 'NO_SHIPPING',
        user_action: 'SUBSCRIBE_NOW',
        return_url: returnUrl,
        cancel_url: cancelUrl
      }
    })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.id) {
    throw new Error('No se pudo crear la suscripción en PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data.details || data)));
  }
  const links = data.links || [];
  const approveLink = links.find(l => l.rel === 'approve');
  if (!approveLink) {
    throw new Error('PayPal no devolvió un link de aprobación para la suscripción ' + data.id + '.');
  }
  return { payment_url: approveLink.href, paypalSubscriptionId: data.id };
}

// Consulta el estado real de una suscripción (ACTIVE, APPROVAL_PENDING,
// SUSPENDED, CANCELLED, EXPIRED...). Se usa tanto en el retorno del
// comprador como para verificar a mano si hace falta.
async function getSubscription(subscriptionId) {
  if (!subscriptionId) throw new Error('Falta el ID de la suscripción a consultar.');
  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v1/billing/subscriptions/' + encodeURIComponent(subscriptionId), {
    headers: { 'Authorization': 'Bearer ' + token }
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error('No se pudo consultar la suscripción en PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data)));
  }
  return data; // data.status es lo que importa
}

// Cancela una suscripción (la pide el cliente, o la cancela William a mano
// para el paquete grande). PayPal no permite "pausar": cancelar es el único
// camino limpio; si el cliente quiere volver, se suscribe de nuevo.
async function cancelSubscription(subscriptionId, reason) {
  if (!subscriptionId) throw new Error('Falta el ID de la suscripción a cancelar.');
  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v1/billing/subscriptions/' + encodeURIComponent(subscriptionId) + '/cancel', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason: reason || 'Cancelado por el cliente' })
  });
  if (resp.status !== 204) {
    const data = await resp.json().catch(() => ({}));
    throw new Error('No se pudo cancelar la suscripción en PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data)));
  }
  return true;
}

// Verifica que un webhook realmente vino de PayPal (a diferencia de
// CoinGate, que solo compara un token compartido, PayPal firma cada evento
// y hay que pedirle a su propia API que confirme la firma). webhookEvent
// debe ser el body CRUDO tal como llegó (re-serializarlo puede romper la
// verificación), y PAYPAL_WEBHOOK_ID es el ID fijo asignado una sola vez al
// registrar la URL del webhook en el dashboard/API de PayPal.
async function verifyWebhookSignature(headers, webhookEvent) {
  if (!PAYPAL_WEBHOOK_ID) {
    throw new Error('Falta configurar PAYPAL_WEBHOOK_ID en las variables de entorno.');
  }
  const token = await getAccessToken();
  const resp = await fetch(PAYPAL_BASE_URL + '/v1/notifications/verify-webhook-signature', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      transmission_id: headers['paypal-transmission-id'],
      transmission_time: headers['paypal-transmission-time'],
      cert_url: headers['paypal-cert-url'],
      auth_algo: headers['paypal-auth-algo'],
      transmission_sig: headers['paypal-transmission-sig'],
      webhook_id: PAYPAL_WEBHOOK_ID,
      webhook_event: webhookEvent
    })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error('No se pudo verificar la firma del webhook con PayPal (' + resp.status + '): ' + (data.message || JSON.stringify(data)));
  }
  return data.verification_status === 'SUCCESS';
}

module.exports = {
  PAYPAL_ENV,
  PAYPAL_BASE_URL,
  CREDIT_PACKS,
  getAccessToken,
  createOrder,
  captureOrder,
  createProduct,
  createPlan,
  createSubscription,
  getSubscription,
  cancelSubscription,
  verifyWebhookSignature
};
