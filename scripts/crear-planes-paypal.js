#!/usr/bin/env node
// scripts/crear-planes-paypal.js
//
// Script de configuración ÚNICA (se corre UNA sola vez, no es parte del
// servidor): crea en PayPal el producto "Garita Labs — Vigía" y los dos
// planes de cobro mensual fijo (chico USD 12, mediano USD 25). El paquete
// grande NO tiene plan aquí a propósito — se vende a la medida, cada
// cliente se negocia aparte.
//
// Cómo correrlo:
//   1. Probar primero en sandbox (PAYPAL_ENV=sandbox, con las credenciales
//      de prueba de tu cuenta de desarrollador de PayPal).
//   2. Cuando confirmes que funciona, correrlo de nuevo con
//      PAYPAL_ENV=live y las credenciales reales — PayPal no comparte
//      productos/planes entre sandbox y producción, hay que crearlos en
//      cada uno por separado.
//   3. El script imprime los IDs resultantes (PROD-... y P-...). Copia los
//      dos plan_id en las variables de entorno de Render:
//        PAYPAL_PLAN_ID_CHICO=P-xxxxxxx
//        PAYPAL_PLAN_ID_MEDIANO=P-xxxxxxx
//      (además de las que ya existen: PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET,
//      PAYPAL_ENV, y la nueva PAYPAL_WEBHOOK_ID — ver más abajo).
//   4. Para PAYPAL_WEBHOOK_ID: en el dashboard de PayPal Developer, en tu
//      app, agrega una URL de webhook apuntando a
//      https://garita-mcp-server.onrender.com/paypal/webhook-suscripciones
//      y suscríbela a los eventos BILLING.SUBSCRIPTION.ACTIVATED,
//      BILLING.SUBSCRIPTION.CANCELLED, BILLING.SUBSCRIPTION.SUSPENDED,
//      BILLING.SUBSCRIPTION.EXPIRED y PAYMENT.SALE.COMPLETED. El ID que
//      PayPal te da ahí (no lo genera este script) es PAYPAL_WEBHOOK_ID.
//
// Comando: PAYPAL_ENV=sandbox PAYPAL_CLIENT_ID=... PAYPAL_CLIENT_SECRET=... node scripts/crear-planes-paypal.js

const paypal = require('../lib/paypal');
const { PAQUETES, PAQUETES_AUTOSERVICIO } = require('../lib/paquetes');

async function main() {
  console.log('Entorno de PayPal:', paypal.PAYPAL_ENV, '(' + paypal.PAYPAL_BASE_URL + ')');
  console.log('Creando producto...');
  const producto = await paypal.createProduct({
    name: 'Garita Labs — Vigía',
    description: 'Agente Vigía de Garita Labs, configurado con un paquete de herramientas de seguridad para servidores MCP.'
  });
  console.log('  Producto creado:', producto.id);

  const planIds = {};
  for (const pack of PAQUETES_AUTOSERVICIO) {
    const config = PAQUETES[pack];
    console.log('Creando plan para el paquete "' + pack + '" (USD ' + config.precio_amount + '/mes)...');
    const plan = await paypal.createPlan({
      productId: producto.id,
      pack,
      nombre: config.nombre,
      precio_amount: config.precio_amount,
      precio_currency: config.precio_currency
    });
    planIds[pack] = plan.id;
    console.log('  Plan creado:', plan.id);
  }

  console.log('\n¡Listo! Copia esto en las variables de entorno de Render:\n');
  console.log('PAYPAL_PLAN_ID_CHICO=' + planIds.chico);
  console.log('PAYPAL_PLAN_ID_MEDIANO=' + planIds.mediano);
  console.log('\nRecuerda también registrar el webhook en el dashboard de PayPal y copiar');
  console.log('PAYPAL_WEBHOOK_ID (ver las instrucciones arriba de este archivo).');
}

main().catch((e) => {
  console.error('Falló la configuración:', e.message);
  process.exit(1);
});
