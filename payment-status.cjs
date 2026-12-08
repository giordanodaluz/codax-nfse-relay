'use strict';

function parseDasPayment(official, period) {
  if (!official || !Array.isArray(official.periodos)) return 'unavailable';
  const occurrences = official.periodos.filter((p) => String(p?.periodoApuracao) === period);
  if (occurrences.length === 0) {
    const valid = official.periodos.every((p) => /^\d{4}(0[1-9]|1[0-2])$/.test(String(p?.periodoApuracao ?? '')) && Array.isArray(p.operacoes));
    return valid ? 'declaration_not_found' : 'unavailable';
  }
  if (occurrences.length !== 1 || !Array.isArray(occurrences[0].operacoes)) return 'unavailable';
  const operations = occurrences[0].operacoes;
  const das = operations.filter((p) => p?.tipoOperacao === 'Geração de DAS' && p.indiceDas);
  const filings = operations.map((p) => p?.indiceDeclaracao).filter(Boolean);
  // Não atribuir um DAS de outra declaração, nem adivinhar entre guias distintas.
  if (filings.length === 0) return operations.length === 0 ? 'declaration_not_found' : 'unconfirmed';
  if (das.length === 0) return 'filed_no_das';
  if (das.length !== 1) return 'unconfirmed';
  const index = das[0].indiceDas;
  if (!/^\d{17}$/.test(String(index.numeroDas ?? '')) || !/^\d{14}$/.test(String(index.dataHoraEmissaoDas ?? ''))) return 'unavailable';
  for (const filing of filings) {
    if (!/^\d{14}$/.test(String(filing.dataHoraTransmissao ?? ''))) return 'unavailable';
    if (String(filing.dataHoraTransmissao) > String(index.dataHoraEmissaoDas)) return 'unconfirmed';
  }
  return index.dasPago === true ? 'paid' : index.dasPago === false ? 'unconfirmed' : 'unavailable';
}

function confirmDarfs(official, period, expected) {
  // expected deve vir do registro fiscal oficial da empresa, jamais de valores digitados por cliente.
  if (!Array.isArray(official) || !Array.isArray(expected) || !expected.length) return false;
  const competence = (value) => /^\d{4}-\d{2}-\d{2}/.test(String(value)) ? String(value).slice(0, 7).replace('-', '') : '';
  const cents = (n) => typeof n === 'number' && Number.isFinite(n) && n > 0 ? Math.round(n * 100) : null;
  const code = (n) => /^\d{1,4}$/.test(String(n)) ? String(n).padStart(4, '0') : '';
  return expected.every((ref) => {
    if (!/^\d{1,17}$/.test(ref.number) || !Array.isArray(ref.parts) || !ref.parts.length) return false;
    const matches = official.filter((p) => String(p?.numeroDocumento) === ref.number
      && p.tipo?.descricaoAbreviada === 'DARF' && competence(p.periodoApuracao) === period && !!p.dataArrecadacao);
    if (matches.length !== 1 || !Array.isArray(matches[0].desmembramentos)) return false;
    const lines = matches[0].desmembramentos;
    return ref.parts.every((part) => {
      if (!code(part.code) || cents(part.amount) === null) return false;
      const hits = lines.filter((line) => competence(line.periodoApuracao) === period
        && code(line.receitaPrincipal?.codigo) === code(part.code)
        && String(line.receitaPrincipal?.extensaoReceita?.codigo ?? '') === String(part.extension ?? ''));
      return hits.length === 1 && cents(hits[0].valorPrincipal) === cents(part.amount);
    });
  });
}

module.exports = { parseDasPayment, confirmDarfs };
