// The app's bill engine, copied UNCHANGED from kiro-pos source/src/html/20-body-and-small-scripts.html, so the server
// prices a QR order exactly as the shop's device will bill it. functions/tests/table.test.ts checks this copy against
// the app's file whenever both repositories are present; copy it again after any engine change.
// deno-lint-ignore-file
// @ts-nocheck
const module: { exports: any } = { exports: {} };
/*
 * KIRO billing engine.
 * Every amount is a whole number of paise (₹315.00 = 31500). No floats touch money.
 * This file is pure: no screen, no storage. The app and the tests use the same code.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.KiroEngine = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MAX_UNIT_PAISE = 100000000; // ₹10,00,000 for one unit
  var MAX_QTY = 9999.999;

  function fail(msg) { throw new Error(msg); }

  function assertPaise(n, what) {
    if (!Number.isSafeInteger(n)) fail(what + ' must be a whole number of paise');
  }

  // round(a / b), halves away from zero. b > 0.
  function divRound(a, b) {
    assertPaise(a, 'Amount');
    var A = BigInt(a), B = BigInt(b);
    if (B <= 0n) fail('Divisor must be positive');
    var neg = A < 0n;
    var q = ((neg ? -A : A) * 2n + B) / (2n * B);
    return Number(neg ? -q : q);
  }

  // round(a * b / c), halves away from zero. c > 0.
  function mulDivRound(a, b, c) {
    var A = BigInt(a) * BigInt(b), C = BigInt(c);
    if (C <= 0n) fail('Divisor must be positive');
    var neg = A < 0n;
    var q = ((neg ? -A : A) * 2n + C) / (2n * C);
    return Number(neg ? -q : q);
  }

  // Split `amount` across `weights` so the parts add up exactly (largest remainder).
  function allocate(amount, weights) {
    assertPaise(amount, 'Amount');
    if (amount < 0) fail('Amount to share must not be negative');
    var W = 0;
    weights.forEach(function (w) {
      if (!Number.isSafeInteger(w) || w < 0) fail('Weights must be whole numbers, 0 or more');
      W += w;
    });
    if (amount === 0 || W === 0) return weights.map(function () { return 0; });
    var A = BigInt(amount), WB = BigInt(W);
    var parts = weights.map(function (w, i) {
      var n = A * BigInt(w);
      return { i: i, base: n / WB, rem: n % WB };
    });
    var left = A;
    parts.forEach(function (p) { left -= p.base; });
    var order = parts.slice().sort(function (x, y) {
      if (y.rem > x.rem) return 1;
      if (y.rem < x.rem) return -1;
      return x.i - y.i;
    });
    for (var k = 0; left > 0n; k++, left--) order[k].base += 1n;
    return parts.map(function (p) { return Number(p.base); });
  }

  function qtyMilli(q) {
    var n = Number(q);
    if (!Number.isFinite(n) || n <= 0) fail('Quantity must be more than 0');
    if (n > MAX_QTY) fail('Quantity is too large');
    var m = Math.round(n * 1000);
    if (m < 1) fail('Quantity is too small');
    return m;
  }

  function lineUnitPaise(line) {
    var p = line.unitPricePaise;
    assertPaise(p, 'Price');
    if (p < 0 || p > MAX_UNIT_PAISE) fail('Price is out of range');
    (line.addons || []).forEach(function (a) {
      assertPaise(a.pricePaise, 'Add-on price');
      if (a.pricePaise < 0 || a.pricePaise > MAX_UNIT_PAISE) fail('Add-on price is out of range');
      p += a.pricePaise;
    });
    return p;
  }

  function lineGrossPaise(line) {
    return mulDivRound(lineUnitPaise(line), qtyMilli(line.qty), 1000);
  }

  function checkComponents(list) {
    (list || []).forEach(function (c) {
      if (!c || typeof c.code !== 'string' || !c.code) fail('Each tax part needs a name');
      if (!Number.isInteger(c.bp) || c.bp < 0 || c.bp > 10000) fail('Tax rate must be between 0 and 100%');
    });
  }

  function sumBp(list) {
    return (list || []).reduce(function (s, c) { return s + c.bp; }, 0);
  }

  function sum(a, b) { return a + b; }

  // A rate group's identity, e.g. "CGST:250|SGST:250".
  function sigOf(list) {
    return list.map(function (c) { return c.code + ':' + c.bp; }).sort().join('|');
  }

  var TAX_ORDER = ['CGST', 'SGST', 'IGST', 'VAT', 'CESS'];

  /*
   * The one place a bill is worked out.
   * input = { lines, discount, ctx }
   *   lines:    [{ id, unitPricePaise, addons:[{pricePaise}], qty, taxComponents:[{code,bp}], cancelled }]
   *   discount: null | { type:'percent', bp } | { type:'amount', paise }
   *   ctx:      { regime:'regular'|'composition'|'none', pricesIncludeTax, roundToRupee,
   *               taxByPlatform, serviceChargeBp, serviceChargeComponents, largeBillBp, largeBillAbovePaise }
   */
  function computeBill(input) {
    var ctx = input.ctx || {};
    var regime = ctx.regime || 'regular';
    if (['regular', 'composition', 'none'].indexOf(regime) < 0) fail('Unknown tax scheme');
    var platform = !!ctx.taxByPlatform;
    var chargeTax = regime === 'regular' && !platform;
    var inclusive = !!ctx.pricesIncludeTax;

    var lines = (input.lines || []).filter(function (l) { return !l.cancelled; });
    var grosses = lines.map(lineGrossPaise);
    var subtotal = grosses.reduce(function (s, g) { return s + g; }, 0);

    var discount = 0;
    var d = input.discount;
    if (d) {
      if (d.type === 'percent') {
        if (!Number.isInteger(d.bp) || d.bp < 0 || d.bp > 10000) fail('Discount must be between 0 and 100%');
        discount = mulDivRound(subtotal, d.bp, 10000);
      } else if (d.type === 'amount') {
        assertPaise(d.paise, 'Discount');
        if (d.paise < 0) fail('Discount must not be negative');
        if (d.paise > subtotal) fail('Discount can’t be more than the bill');
        discount = d.paise;
      } else {
        fail('Unknown discount type');
      }
    }
    var shares = allocate(discount, grosses);
    var nets = grosses.map(function (g, i) { return g - shares[i]; });
    var lgBp = ctx.largeBillBp || 0, lgAbove = ctx.largeBillAbovePaise || 0;
    if (lgBp) {
      if (!Number.isInteger(lgBp) || lgBp < 0 || lgBp > 1000) fail('Convenience fee must be between 0 and 10%');
      assertPaise(lgAbove, 'Convenience fee limit');
    }
    var comps = lines.map(function (l) {
      var c = chargeTax ? (l.taxComponents || []) : [];
      checkComponents(c);
      return c;
    });

    // GST is worked out on each rate group's total, then shared back to the lines.
    // This keeps the printed maths exact: "CGST 2.5% on ₹270.00 = ₹6.75".
    var lineTaxable = nets.slice();
    var lineTaxes = lines.map(function () { return []; });

    if (inclusive) {
      var incGroups = {};
      lines.forEach(function (l, i) {
        if (!comps[i].length) return;
        var s = sigOf(comps[i]);
        (incGroups[s] = incGroups[s] || { comps: comps[i], idx: [] }).idx.push(i);
      });
      Object.keys(incGroups).forEach(function (s) {
        var g = incGroups[s];
        var weights = g.idx.map(function (i) { return nets[i]; });
        var groupNet = weights.reduce(sum, 0);
        var base = mulDivRound(groupNet, 10000, 10000 + sumBp(g.comps));
        g.comps.forEach(function (c) {
          var parts = allocate(mulDivRound(base, c.bp, 10000), weights);
          g.idx.forEach(function (i, k) { lineTaxes[i].push({ code: c.code, bp: c.bp, paise: parts[k] }); });
        });
        g.idx.forEach(function (i) {
          lineTaxable[i] = nets[i] - lineTaxes[i].reduce(function (t, x) { return t + x.paise; }, 0);
        });
      });
    }

    var foodTaxable = lineTaxable.reduce(sum, 0);

    // Optional service charge, on the food value before tax. Off unless the shop turns it on.
    var scBp = ctx.serviceChargeBp || 0;
    if (scBp && (!Number.isInteger(scBp) || scBp < 0 || scBp > 2500)) fail('Service charge must be between 0 and 25%');
    var scTaxable = scBp ? mulDivRound(foodTaxable, scBp, 10000) : 0;
    var scComps = scBp && chargeTax ? (ctx.serviceChargeComponents || []) : [];
    checkComponents(scComps);
    var scTaxes = [];

    if (!inclusive) {
      var exGroups = {};
      var join = function (c, key, weight) {
        if (!c.length) return;
        var s = sigOf(c);
        var g = exGroups[s] = exGroups[s] || { comps: c, keys: [], weights: [] };
        g.keys.push(key);
        g.weights.push(weight);
      };
      lines.forEach(function (l, i) { join(comps[i], i, lineTaxable[i]); });
      if (scTaxable) join(scComps, 'sc', scTaxable);
      Object.keys(exGroups).forEach(function (s) {
        var g = exGroups[s];
        var base = g.weights.reduce(sum, 0);
        g.comps.forEach(function (c) {
          var parts = allocate(mulDivRound(base, c.bp, 10000), g.weights);
          g.keys.forEach(function (key, k) {
            var t = { code: c.code, bp: c.bp, paise: parts[k] };
            if (key === 'sc') scTaxes.push(t); else lineTaxes[key].push(t);
          });
        });
      });
    } else if (scTaxable) {
      scTaxes = scComps.map(function (c) { return { code: c.code, bp: c.bp, paise: mulDivRound(scTaxable, c.bp, 10000) }; });
    }

    var outLines = lines.map(function (l, i) {
      var tax = lineTaxes[i].reduce(function (s, t) { return s + t.paise; }, 0);
      return { id: l.id, gross: grosses[i], discount: shares[i], taxable: lineTaxable[i], taxes: lineTaxes[i], tax: tax, total: lineTaxable[i] + tax };
    });
    var sc = { bp: scBp, taxable: scTaxable, taxes: scTaxes, tax: scTaxes.reduce(function (s, t) { return s + t.paise; }, 0) };

    // Convenience fee: when the whole bill (items, service charge and GST, before round off) is MORE than the
    // limit, the customer pays this percent of that whole bill extra. The fee already holds its own GST: it is
    // shared over the dishes by their value, and each share's GST (at that dish's own rate) is taken out of it.
    // So the customer pays exactly bill x (1 + percent), and GST stays correct. Off when largeBillBp is 0.
    var fee = { bp: lgBp, above: lgAbove, paise: 0, taxable: 0, taxes: [], tax: 0 };
    var feeRows = [];
    var preTotal = foodTaxable + sc.taxable + outLines.reduce(function (s, l) { return s + l.tax; }, 0) + sc.tax;
    if (lgBp && preTotal > lgAbove && preTotal > 0) {
      fee.paise = mulDivRound(preTotal, lgBp, 10000);
      var parts = outLines.map(function (l) { return { total: l.taxable + l.tax, comps: comps[outLines.indexOf(l)] }; });
      if (sc.taxable) parts.push({ total: sc.taxable + sc.tax, comps: scComps });
      var feeShares = allocate(fee.paise, parts.map(function (x) { return x.total; }));
      // Work the GST out once per rate group (not dish by dish), so CGST and SGST stay equal.
      var fg = {}, fgKeys = [];
      parts.forEach(function (x, i) {
        var k = x.comps.length ? sigOf(x.comps) : '-';
        if (!fg[k]) { fg[k] = { comps: x.comps, share: 0 }; fgKeys.push(k); }
        fg[k].share += feeShares[i];
      });
      fgKeys.forEach(function (k) {
        var g = fg[k], share = g.share;
        if (!share) return;
        var cBp = sumBp(g.comps), base = g.comps.length ? mulDivRound(share, 10000, 10000 + cBp) : share;
        var taxIn = share - base;
        fee.taxable += base;
        if (g.comps.length) {
          var split = allocate(taxIn, g.comps.map(function (c) { return c.bp; }));
          g.comps.forEach(function (c, j) { var t = { code: c.code, bp: c.bp, paise: split[j] }; fee.taxes.push(t); feeRows.push([t, base]); });
        }
      });
      fee.tax = fee.taxes.reduce(function (s, t) { return s + t.paise; }, 0);
    }

    var rowMap = {};
    var addRow = function (t, base) {
      var k = t.code + '@' + t.bp;
      var r = rowMap[k] = rowMap[k] || { code: t.code, bp: t.bp, taxable: 0, paise: 0 };
      r.paise += t.paise;
      r.taxable += base;
    };
    outLines.forEach(function (l) { l.taxes.forEach(function (t) { addRow(t, l.taxable); }); });
    scTaxes.forEach(function (t) { addRow(t, scTaxable); });
    feeRows.forEach(function (r) { addRow(r[0], r[1]); });
    var taxRows = Object.keys(rowMap).map(function (k) { return rowMap[k]; }).sort(function (a, b) {
      var ia = TAX_ORDER.indexOf(a.code), ib = TAX_ORDER.indexOf(b.code);
      ia = ia < 0 ? 99 : ia; ib = ib < 0 ? 99 : ib;
      return ia - ib || a.bp - b.bp || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0);
    });

    var taxable = foodTaxable + sc.taxable + fee.taxable;
    var tax = outLines.reduce(function (s, l) { return s + l.tax; }, 0) + sc.tax + fee.tax;
    var beforeRound = taxable + tax;
    var total = ctx.roundToRupee ? divRound(beforeRound, 100) * 100 : beforeRound;

    return {
      lines: outLines,
      subtotal: subtotal,
      discount: discount,
      serviceCharge: sc,
      largeBill: fee,
      taxable: taxable,
      tax: tax,
      taxRows: taxRows,
      roundOff: total - beforeRound,
      total: total,
      itemCount: lines.reduce(function (s, l) { return s + (l.unit === 'kg' ? 1 : Math.round(Number(l.qty))); }, 0),
      docType: platform ? 'platform_order' : (regime === 'regular' ? 'tax_invoice' : 'bill_of_supply')
    };
  }

  // ---------- dates and bill numbers ----------

  // Speed (6 Dec 2026): building an Intl formatter is slow, and the dashboard asks for thousands of dates.
  // One formatter per time zone, and the last 20,000 answers remembered (same time + zone = same day).
  var DP_FMT = {}, DP_MEMO = new Map();
  function dateParts(date, timeZone) {
    var t = date.getTime(), mk = timeZone + '|' + t, hit = DP_MEMO.get(mk);
    if (hit) return { y: hit.y, m: hit.m, d: hit.d, key: hit.key };
    var f = DP_FMT[timeZone] || (DP_FMT[timeZone] = new Intl.DateTimeFormat('en-CA', { timeZone: timeZone, year: 'numeric', month: '2-digit', day: '2-digit' }));
    var out = {};
    f.formatToParts(date).forEach(function (p) { out[p.type] = p.value; });
    var r = { y: Number(out.year), m: Number(out.month), d: Number(out.day), key: out.year + '-' + out.month + '-' + out.day };
    if (DP_MEMO.size > 20000) DP_MEMO.clear();
    if (!isNaN(t)) DP_MEMO.set(mk, r);
    return { y: r.y, m: r.m, d: r.d, key: r.key };
  }

  // Indian financial year runs 1 April to 31 March.
  function financialYear(date, timeZone) {
    var p = dateParts(date, timeZone);
    var start = p.m >= 4 ? p.y : p.y - 1;
    var a = String(start % 100).padStart(2, '0');
    var b = String((start + 1) % 100).padStart(2, '0');
    return { start: start, short: a + b, label: start + '-' + b };
  }

  var SERIES_RE = /^[A-Z0-9]{1,4}$/;

  // GST rule: a unique, consecutive number of at most 16 characters per financial year.
  function invoiceNumber(series, fyShort, seq) {
    if (!SERIES_RE.test(series)) fail('Bill series must be 1 to 4 capital letters or digits');
    if (!/^\d{4}$/.test(fyShort)) fail('Financial year must look like 2627');
    if (!Number.isInteger(seq) || seq < 1 || seq > 999999) fail('Bill number is out of range');
    var s = series + '/' + fyShort + '/' + String(seq).padStart(6, '0');
    if (s.length > 16) fail('Bill number is longer than 16 characters');
    return s;
  }

  // ---------- money in and out ----------

  // Money is shown in the shop's currency (country chosen at setup, 30 Nov 2026). India stays ₹ with lakh grouping.
  // Only currencies with 2 decimals are allowed, because every amount is kept in hundredths (paise, cents, fils).
  var fmt2, fmt0, CUR = { code: 'INR', locale: 'en-IN', symbol: '₹' };
  function setCurrency(code, locale) {
    try {
      var a = new Intl.NumberFormat(locale, { style: 'currency', currency: code, minimumFractionDigits: 2, maximumFractionDigits: 2 });
      if (a.resolvedOptions().currency !== code) throw new Error('currency');
      fmt2 = a; fmt0 = new Intl.NumberFormat(locale, { style: 'currency', currency: code, minimumFractionDigits: 0, maximumFractionDigits: 0 });
    } catch (e) { code = 'INR'; locale = 'en-IN'; return setCurrency(code, locale); }
    var sym = (fmt2.formatToParts(1).filter(function (p) { return p.type === 'currency'; })[0] || {}).value || code;
    CUR = { code: code, locale: locale, symbol: sym };
    return CUR;
  }
  setCurrency('INR', 'en-IN');

  function formatINR(paise, opts) {
    assertPaise(paise, 'Amount');
    if (opts && opts.compact && paise % 100 === 0) return fmt0.format(paise / 100);
    return fmt2.format(paise / 100);
  }

  function paiseToDecimal(paise) {
    assertPaise(paise, 'Amount');
    var neg = paise < 0, p = Math.abs(paise);
    return (neg ? '-' : '') + Math.floor(p / 100) + '.' + String(p % 100).padStart(2, '0');
  }

  // "315", "315.5", "1,250.00", "₹ 40" → paise. Returns null when it isn't a valid amount.
  function parseRupees(text) {
    var s = String(text == null ? '' : text).trim().split(CUR.symbol).join('').replace(/[₹,\s]/g, '');
    if (!/^\d{1,8}(\.\d{0,2})?$/.test(s)) return null;
    var parts = s.split('.');
    return Number(parts[0]) * 100 + Number(((parts[1] || '') + '00').slice(0, 2));
  }

  // "10", "12.5" → basis points (1000, 1250). Returns null when invalid or over 100%.
  function parsePercentBp(text) {
    var s = String(text == null ? '' : text).trim().replace(/[%\s]/g, '');
    if (!/^\d{1,3}(\.\d{0,2})?$/.test(s)) return null;
    var parts = s.split('.');
    var bp = Number(parts[0]) * 100 + Number(((parts[1] || '') + '00').slice(0, 2));
    return bp > 10000 ? null : bp;
  }

  function percentLabel(bp) {
    return (bp % 100 === 0 ? String(bp / 100) : (bp / 100).toFixed(2).replace(/0$/, '')) + '%';
  }

  function paymentState(totalPaise, payments) {
    var paid = (payments || []).reduce(function (s, p) { return s + p.amountPaise; }, 0);
    return { paid: paid, due: Math.max(0, totalPaise - paid) };
  }

  // ---------- UPI ----------

  function upiEncode(s) {
    return encodeURIComponent(s).replace(/%40/g, '@');
  }

  function upiLink(opts) {
    var u = 'upi://pay?pa=' + upiEncode(opts.vpa) + '&pn=' + upiEncode(opts.name || '');
    if (opts.amountPaise) u += '&am=' + paiseToDecimal(opts.amountPaise);
    u += '&cu=INR';
    if (opts.note) u += '&tn=' + upiEncode(String(opts.note).slice(0, 50));
    return u;
  }

  // ---------- checks ----------

  var valid = {
    phone: function (s) { return /^[6-9]\d{9}$/.test(String(s || '')); },
    gstin: function (s) { return /^\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/.test(String(s || '')); },
    fssai: function (s) { return /^\d{14}$/.test(String(s || '')); },
    vpa: function (s) { return /^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z][a-zA-Z0-9.\-]{1,64}$/.test(String(s || '')); },
    series: function (s) { return SERIES_RE.test(String(s || '')); },
    hsn: function (s) { return /^\d{4,8}$/.test(String(s || '')); }
  };

  // ---------- plain-text bill (WhatsApp, SMS) ----------

  function qtyLabel(line) {
    if (line.unit === 'kg') {
      var g = Math.round(Number(line.qty) * 1000);
      return g < 1000 ? g + ' g' : (g / 1000) + ' kg';
    }
    return String(line.qty);
  }

  function billText(order, bill, shop) {
    var out = [];
    out.push(shop.name);
    if (bill.docType === 'bill_of_supply') out.push('Bill of supply');
    if (order.token) out.push('Token ' + order.token);
    out.push('Bill ' + (order.invoiceNo || '(not final)'));
    var live = (order.lines || []).filter(function (l) { return !l.cancelled; });
    live.forEach(function (l, i) {
      var name = l.name + (l.variant ? ' (' + l.variant + ')' : '');
      out.push(qtyLabel(l) + ' x ' + name + '  ' + formatINR(bill.lines[i] ? bill.lines[i].gross : 0));
    });
    if (bill.discount) out.push('Discount  -' + formatINR(bill.discount));
    if (bill.largeBill && bill.largeBill.paise) out.push('Convenience fee ' + percentLabel(bill.largeBill.bp) + '  ' + formatINR(bill.largeBill.taxable != null ? bill.largeBill.taxable : bill.largeBill.paise));
    if (bill.serviceCharge.taxable) out.push('Service charge  ' + formatINR(bill.serviceCharge.taxable));
    bill.taxRows.forEach(function (t) { out.push(t.code + ' ' + percentLabel(t.bp) + '  ' + formatINR(t.paise)); });
    if (bill.roundOff) out.push('Round off  ' + formatINR(bill.roundOff));
    out.push('Total  ' + formatINR(bill.total));
    if (shop.gstin) out.push('GSTIN ' + shop.gstin);
    if (shop.footer) out.push(shop.footer);
    return out.join('\n');
  }

  return {
    MAX_UNIT_PAISE: MAX_UNIT_PAISE,
    divRound: divRound,
    mulDivRound: mulDivRound,
    allocate: allocate,
    qtyMilli: qtyMilli,
    lineGrossPaise: lineGrossPaise,
    computeBill: computeBill,
    dateParts: dateParts,
    financialYear: financialYear,
    invoiceNumber: invoiceNumber,
    formatINR: formatINR,
    setCurrency: setCurrency,
    currency: function () { return CUR; },
    paiseToDecimal: paiseToDecimal,
    parseRupees: parseRupees,
    parsePercentBp: parsePercentBp,
    percentLabel: percentLabel,
    paymentState: paymentState,
    upiLink: upiLink,
    qtyLabel: qtyLabel,
    billText: billText,
    valid: valid
  };
});
export const KiroEngine = module.exports;
