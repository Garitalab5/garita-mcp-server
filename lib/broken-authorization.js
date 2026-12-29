"use strict";
// Detector de riesgo de autorización rota entre dueños de un recurso (IDOR /
// "Broken Object Level Authorization" — API1:2023 del OWASP API Security Top 10)
// ================================================================================
// Problema real: una herramienta MCP puede AUTENTICAR correctamente a quien
// llama (confirmar que su llave/token/sesión existe y es válida) y aun así
// nunca AUTORIZAR qué puede ver — es decir, nunca comprobar que el recurso
// pedido por un ID (un project_id, un order_id, un ticket_id) le pertenece a
// ese mismo cliente/tenant/usuario. El resultado es que cualquiera con su
// propia llave válida puede leer datos de otro cliente con solo cambiar el ID
// que pide — sin que nada en el servidor lo frene.
//
// Es el ejemplo de libro de "confused deputy": la herramienta actúa como
// intermediario con un token de servicio de privilegio total (puede leer
// CUALQUIER recurso de CUALQUIER cliente), y el único límite entre clientes
// depende de que el agente "se porte bien" eligiendo solo sus propios IDs —
// nada del lado del servidor lo exige. Confirmado en una prueba real de
// Garita Labs (29 dic 2026, catálogo público) contra un proxy de CRM de
// PawelKozy/mcp-breach-to-fix-labs: el agente Vigía lo diagnosticó por
// lectura manual del código porque ningún otro detector de este servidor
// cubre esta categoría — exactamente el hueco que esta herramienta llena.
//
// Esta herramienta revisa dos señales distintas, independientes entre sí:
// (1) una función de autenticación/resolución de identidad (valida una llave,
// un token o una sesión y devuelve de quién es) cuyo resultado se descarta
// por completo o se captura en una variable que después nunca se vuelve a
// usar; y (2) una búsqueda de un recurso por su ID que lo devuelve
// directamente, sin ninguna comparación cercana contra un campo de
// dueño/tenant/cliente. Cuando aparecen las dos juntas, es casi siempre el
// patrón completo del bug real.
//
// Esto es un análisis ESTÁTICO por patrones de texto sobre el CÓDIGO de una
// función (no ejecuta nada, no entiende el flujo de datos real) — mismo
// enfoque y mismas limitaciones que lib/sql-injection.js y
// lib/token-passthrough.js: no reemplaza un analizador de sintaxis (AST) real
// ni una auditoría de seguridad formal, y no detecta una autorización rota
// cuya única señal esté en un archivo o función que esta herramienta no vio.

function bucket(score) {
  if (score >= 80) return { label: 'Aceptable', sev: 'ok' };
  if (score >= 50) return { label: 'Riesgo moderado', sev: 'warn' };
  return { label: 'Alto riesgo', sev: 'critical' };
}

function contextSnippet(text, idx, len) {
  var start = Math.max(0, idx - 34);
  var end = Math.min(text.length, idx + len + 34);
  var prefix = start > 0 ? '…' : '';
  var suffix = end < text.length ? '…' : '';
  return prefix + text.slice(start, idx) + '[' + text.slice(idx, idx + len) + ']' + text.slice(idx + len, end) + suffix;
}

// Nombres típicos de una función que autentica/resuelve identidad: valida una
// llave/token/sesión y devuelve de quién es (tenant, usuario, cliente, cuenta).
var LLAMADA_RESOLUCION_IDENTIDAD = /\b(_?(?:validate|authenticate|resolve|verify|check)_?(?:api_?key|token|session|user|tenant|cliente|client|account|identity|auth)\w*)\s*\(/gi;

// Nombre de variable asignado justo antes de la llamada (captura el resultado).
// Se descarta después si es en realidad "==", "!=", "<=", ">=" (comparación,
// no asignación) o una palabra reservada como "try"/"if" seguida de ":".
var ASIGNACION_ANTES = /([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?$/;
var PALABRA_RESERVADA = /^(?:try|else|finally|def|class|if|elif|for|while|catch|except|do|switch|case|default|return|async|function|with|lambda)$/;

function esAsignacionRealAntes(antes, asignMatch) {
  if (!asignMatch) return null;
  if (PALABRA_RESERVADA.test(asignMatch[1])) return null;
  var eqIdx = antes.lastIndexOf('=', asignMatch.index + asignMatch[0].length);
  var prevChar = antes.slice(0, eqIdx).replace(/\s+$/, '').slice(-1);
  if (prevChar === '=' || prevChar === '!' || prevChar === '<' || prevChar === '>') return null; // ==, !=, <=, >=
  return asignMatch[1];
}

// Búsqueda de un recurso por un identificador que lo devuelve directo: un
// "if" que compara un campo (acceso por corchete o punto) contra algo que
// parece un parámetro de ID, seguido de cerca por un "return" del objeto.
var BUSQUEDA_POR_ID_CON_RETORNO = /if\s*\(?\s*[\w.\[\]'"]+\s*(?:==|===)\s*\w*[Ii]d\w*\s*\)?\s*:?\s*\{?[^\n{}]{0,40}\n?\s*return\b/g;

// Señal de que, cerca de esa búsqueda, SÍ se compara un campo de
// dueño/tenant/cliente — es decir, la autorización por recurso sí existe.
var COMPARA_DUENO = /\b(?:tenant|owner|propietari[oa]|due[ñn][oa]|cliente_id|client_id|customer_id|account_id|org(?:anization)?_id|user_id|usuario_id)\b[^\n]{0,30}(?:==|===|!=)|(?:==|===|!=)[^\n]{0,30}\b(?:tenant|owner|propietari[oa]|due[ñn][oa]|cliente_id|client_id|customer_id|account_id|org(?:anization)?_id|user_id|usuario_id)\b/i;

// La propia DEFINICIÓN de la función (def nombre(...): / function nombre(...) {)
// no cuenta como una llamada — solo nos interesa dónde se INVOCA.
var ES_DEFINICION = /\b(?:def|function|async\s+function|class)\s*\*?\s*$/;

function findResolucionesIdentidad(text) {
  var resultados = [];
  var re = new RegExp(LLAMADA_RESOLUCION_IDENTIDAD.source, LLAMADA_RESOLUCION_IDENTIDAD.flags);
  var m;
  while ((m = re.exec(text))) {
    var antesPalabra = text.slice(Math.max(0, m.index - 20), m.index);
    if (ES_DEFINICION.test(antesPalabra)) {
      if (m.index === re.lastIndex) re.lastIndex++;
      continue; // es la definición de la función, no una llamada
    }
    var antes = text.slice(Math.max(0, m.index - 60), m.index);
    var asign = ASIGNACION_ANTES.exec(antes);
    var variable = esAsignacionRealAntes(antes, asign);
    resultados.push({
      index: m.index,
      callText: m[0],
      variable: variable
    });
    if (m.index === re.lastIndex) re.lastIndex++;
  }
  return resultados;
}

function variableUsadaDespues(text, variable, desdeIndex) {
  if (!variable) return false;
  // "desdeIndex" apunta al inicio de la LLAMADA (ej. "_validate_api_key("),
  // que queda después del nombre de la variable en "tenant = _validate_api_key(...)"
  // — así que el propio "tenant =" de la asignación ya queda FUERA de "resto",
  // y cualquier coincidencia encontrada aquí es un uso real posterior.
  var resto = text.slice(desdeIndex);
  var usoRe = new RegExp('\\b' + variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b');
  return usoRe.test(resto);
}

function findBusquedasSinDueno(text) {
  var hallados = [];
  var re = new RegExp(BUSQUEDA_POR_ID_CON_RETORNO.source, BUSQUEDA_POR_ID_CON_RETORNO.flags);
  var m;
  while ((m = re.exec(text))) {
    var winStart = Math.max(0, m.index - 300);
    var winEnd = Math.min(text.length, m.index + m[0].length + 200);
    var ventana = text.slice(winStart, winEnd);
    if (!COMPARA_DUENO.test(ventana)) {
      hallados.push({ index: m.index, matchText: m[0] });
    }
    if (m.index === re.lastIndex) re.lastIndex++;
  }
  return hallados;
}

// input: { codigo: string, lenguaje?: string } — "lenguaje" es solo informativo.
function checkBrokenAuthorizationRisk(input) {
  input = input || {};
  var codigo = input.codigo;
  if (typeof codigo !== 'string' || !codigo.trim()) {
    throw new Error('Debes enviar "codigo" (el código fuente de la función/herramienta que autentica y despues busca un recurso por ID) con contenido.');
  }
  var text = codigo;
  var findings = [];
  var deduction = 0;

  var resoluciones = findResolucionesIdentidad(text);
  var identidadDescartada = resoluciones.filter(function (r) {
    if (!r.variable) return true; // llamada "suelta", sin capturar el resultado
    return !variableUsadaDespues(text, r.variable, r.index);
  });

  if (identidadDescartada.length > 0) {
    deduction += 40;
    var r0 = identidadDescartada[0];
    findings.push({
      sev: 'critical',
      label: r0.variable
        ? 'Una función que resuelve la identidad de quien llama (' + r0.callText.replace(/\($/, '') + ') guarda el resultado en "' + r0.variable + '", pero esa variable nunca se vuelve a usar después — la identidad se autentica y se descarta'
        : 'Una función que resuelve la identidad de quien llama (' + r0.callText.replace(/\($/, '') + ') se invoca sin capturar su resultado — solo confirma que la llave/token existe, nunca se usa después para autorizar nada',
      snippet: contextSnippet(text, r0.index, r0.callText.length)
    });
  }

  var busquedas = findBusquedasSinDueno(text);
  if (busquedas.length > 0) {
    deduction += 45;
    var b0 = busquedas[0];
    findings.push({
      sev: 'critical',
      label: 'Búsqueda de un recurso por su identificador (ID) que lo devuelve directo, sin ninguna comparación cercana contra un campo de dueño/tenant/cliente — cualquiera que sepa o adivine el ID puede leer el recurso de otro, el patrón clásico de IDOR / autorización rota a nivel de objeto (API1:2023 del OWASP API Security Top 10)',
      snippet: contextSnippet(text, b0.index, b0.matchText.length)
    });
  }

  if (identidadDescartada.length > 0 && busquedas.length > 0) {
    deduction += 10; // las dos señales juntas son casi siempre el bug completo, no una coincidencia
  }

  if (findings.length === 0) {
    findings.push({
      sev: 'ok',
      label: 'No se encontró el patrón de una identidad resuelta y descartada junto con una búsqueda de recurso por ID sin comparar dueño. Esto no confirma que la autorización esté bien — solo que no apareció este patrón de texto concreto.',
      snippet: null
    });
  }

  var score = Math.max(0, Math.min(100, 100 - deduction));
  var b = bucket(score);

  return {
    puntaje: score,
    veredicto: b.label,
    resumen: 'Se encontraron ' + resoluciones.length + ' función(es) de resolución de identidad (' + identidadDescartada.length + ' con el resultado descartado o sin usar) y ' + busquedas.length + ' búsqueda(s) por ID sin comparación de dueño cercana.',
    hallazgos: findings.map(function (f) { return { severidad: f.sev, etiqueta: f.label, fragmento: f.snippet }; })
  };
}

module.exports = {
  checkBrokenAuthorizationRisk: checkBrokenAuthorizationRisk,
  findResolucionesIdentidad: findResolucionesIdentidad,
  findBusquedasSinDueno: findBusquedasSinDueno,
  bucket: bucket
};
