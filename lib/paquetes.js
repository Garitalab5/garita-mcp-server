"use strict";
// Garita MCP — paquetes "superagente" de Vigía (cobro mensual recurrente)
// ============================================================================
// Fuente de verdad de qué herramientas cubre cada paquete, cuántos
// servidores/agentes puede vigilar, y su precio. Decidido con William el
// 30 dic 2026: chico USD 12/mes, mediano USD 25/mes, ambos autoservicio con
// un plan fijo en PayPal; grande es a la medida (precio por agente vigilado,
// acordado a mano con el cliente) — por eso "grande" no tiene un
// paypalPlanId fijo, se arma un plan aparte en PayPal cada vez que se vende.
//
// A diferencia de lib/coingate.js (créditos de una sola vez, 1 crédito = 1
// llamada), un paquete es una mensualidad: mientras esté "activo", las
// herramientas de la lista son GRATIS a través de Vigía (POST
// /vigia/analizar) — no consumen créditos ni usos gratis. Fuera de esa
// lista, o si el paquete no está activo, todo sigue funcionando exactamente
// igual que hoy (créditos/usos gratis por llamada).
//
// Importante: el paquete solo aplica al agente Vigía (POST /vigia/analizar),
// no al acceso directo a las 32 herramientas por /mcp — ahí sigue mandando
// el sistema de créditos de siempre. Esto porque lo que se vende como
// "paquete chico/mediano/grande" es Vigía configurado con un subconjunto de
// herramientas, tal como lo describió William, no acceso ilimitado a /mcp.

const PAQUETES = {
  chico: {
    id: 'chico',
    nombre: 'Chico',
    precio_amount: 12,
    precio_currency: 'USD',
    label: 'Paquete chico (5 herramientas, 1 servidor)',
    maxServidores: 1,
    herramientas: [
      'detect_hardcoded_secrets_risk',
      'detect_command_injection_risk',
      'detect_ssrf_risk',
      'detect_missing_auth_risk',
      'check_known_vulnerabilities'
    ]
  },
  mediano: {
    id: 'mediano',
    nombre: 'Mediano',
    precio_amount: 25,
    precio_currency: 'USD',
    label: 'Paquete mediano (12 herramientas, 1 servidor)',
    maxServidores: 1,
    herramientas: [
      'detect_hardcoded_secrets_risk',
      'detect_command_injection_risk',
      'detect_ssrf_risk',
      'detect_missing_auth_risk',
      'check_known_vulnerabilities',
      'detect_sql_injection_risk',
      'detect_path_traversal_risk',
      'detect_insecure_deserialization_risk',
      'detect_token_passthrough_risk',
      'detect_poisoned_tool_descriptions',
      'check_package_authenticity',
      'detect_dynamic_code_risk'
    ]
  },
  grande: {
    id: 'grande',
    nombre: 'Grande',
    precio_amount: null, // a la medida — ver nota arriba, no autoservicio
    precio_currency: 'USD',
    label: 'Paquete grande (20 herramientas, varios servidores/agentes)',
    maxServidores: 200, // tope técnico por defecto; el número real vigilado se acuerda con cada cliente
    herramientas: [
      'detect_hardcoded_secrets_risk',
      'detect_command_injection_risk',
      'detect_ssrf_risk',
      'detect_missing_auth_risk',
      'check_known_vulnerabilities',
      'detect_sql_injection_risk',
      'detect_path_traversal_risk',
      'detect_insecure_deserialization_risk',
      'detect_token_passthrough_risk',
      'detect_poisoned_tool_descriptions',
      'check_package_authenticity',
      'detect_dynamic_code_risk',
      'detect_mcp_stdio_launch_risk',
      'detect_cross_client_leak_risk',
      'detect_output_schema_ssrf_risk',
      'detect_dns_rebinding_risk',
      'detect_toxic_flow_risk',
      'detect_single_point_of_failure_risk',
      'detect_broken_authorization_risk',
      'detect_excessive_agency_risk'
    ]
  }
};

// Paquetes que se pueden contratar solos, con un botón de pago (tienen
// precio fijo y un plan ya creado en PayPal). "grande" queda afuera a
// propósito — se vende a la medida, ver nota arriba.
const PAQUETES_AUTOSERVICIO = ['chico', 'mediano'];

function esHerramientaDelPaquete(paqueteId, nombreHerramienta) {
  const paquete = PAQUETES[paqueteId];
  if (!paquete) return false;
  return paquete.herramientas.includes(nombreHerramienta);
}

module.exports = { PAQUETES, PAQUETES_AUTOSERVICIO, esHerramientaDelPaquete };
