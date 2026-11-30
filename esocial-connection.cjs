const https = require('node:https');
const forge = require('node-forge');

// Official URLs: eSocial Developer Manual and Produção Restrita documentation.
function endpoints(environment = 'homologacao') {
  if (!['homologacao', 'producao'].includes(environment)) throw new Error('Ambiente eSocial inválido.');
  const test = 'https://webservices.producaorestrita.esocial.gov.br';
  return {
    envio: `${environment === 'producao' ? 'https://webservices.envio.esocial.gov.br' : test}/servicos/empregador/enviarloteeventos/WsEnviarLoteEventos.svc`,
    consulta: `${environment === 'producao' ? 'https://webservices.consulta.esocial.gov.br' : test}/servicos/empregador/consultarloteeventos/WsConsultarLoteEventos.svc`,
  };
}

function certificateMaterial(cert, now = new Date()) {
  const p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(forge.util.decode64(cert.pfx)), cert.password);
  const bags = (type) => Object.values(p12.getBags({ bagType: type })).flat().filter(Boolean);
  const key = bags(forge.pki.oids.pkcs8ShroudedKeyBag).find((b) => b.key)?.key
    || bags(forge.pki.oids.keyBag).find((b) => b.key)?.key;
  if (!key) throw new Error('O A1 não contém chave privada.');
  const certs = bags(forge.pki.oids.certBag).map((b) => b.cert).filter(Boolean);
  const leaf = certs.find((c) => c.publicKey.n?.equals(key.n) && c.publicKey.e?.equals(key.e));
  if (!leaf) throw new Error('Nenhum certificado corresponde à chave privada do A1.');
  if (now < leaf.validity.notBefore || now > leaf.validity.notAfter) throw new Error('O certificado A1 está fora da validade.');
  const chain = [leaf];
  while (!chain[chain.length - 1].isIssuer(chain[chain.length - 1])) {
    const current = chain[chain.length - 1];
    const issuer = certs.find((c) => !chain.includes(c) && c.isIssuer(current) && c.verify(current));
    if (!issuer) break;
    chain.push(issuer);
  }
  return {
    key: forge.pki.privateKeyToPem(key),
    cert: chain.map((c) => forge.pki.certificateToPem(c)).join(''),
    summary: { valid: true, notAfter: leaf.validity.notAfter.toISOString(), chainCertificates: chain.length, issuerIncluded: chain.length > 1 },
  };
}

function request(urlStr, headers, body, material, method = 'POST', timeout = 90000) {
  const agent = new https.Agent({ key: material.key, cert: material.cert, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', keepAlive: false });
  const url = new URL(urlStr);
  let phase = 'dns';
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => req.destroy(Object.assign(new Error('Tempo esgotado no eSocial.'), { code: 'ETIMEDOUT' })), timeout);
    const finish = () => { clearTimeout(timer); agent.destroy(); };
    const req = https.request({ hostname: url.hostname, path: url.pathname + url.search, method, agent, headers: { ...headers, 'content-length': Buffer.byteLength(body) } }, (res) => {
      phase = 'http';
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('error', (e) => { finish(); reject(Object.assign(e, { phase })); });
      res.on('end', () => { finish(); resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8'), phase }); });
    });
    req.on('socket', (socket) => {
      socket.once('lookup', () => { phase = 'tcp'; });
      socket.once('connect', () => { phase = 'tls'; });
      socket.once('secureConnect', () => { phase = 'http'; });
    });
    req.on('error', (e) => { finish(); reject(Object.assign(e, { phase })); });
    req.end(body);
  });
}

async function diagnose(cert) {
  const material = certificateMaterial(cert);
  const checks = await Promise.all(['homologacao', 'producao'].map(async (environment) => {
    const results = await Promise.all(Object.entries(endpoints(environment)).map(async ([operation, url]) => {
      try {
        const r = await request(`${url}?singleWsdl`, {}, '', material, 'GET', 15000);
        return [operation, { url, status: r.status, phase: r.phase, wsdl: r.status === 200 && /definitions|description/i.test(r.text) }];
      } catch (e) {
        return [operation, { url, status: 0, phase: e.phase || 'certificate', code: e.code || 'REQUEST_FAILED' }];
      }
    }));
    return [environment, Object.fromEntries(results)];
  }));
  return { certificate: material.summary, environments: Object.fromEntries(checks), eventsSent: false };
}

module.exports = { endpoints, certificateMaterial, request, diagnose };