'use strict';

/**
 * Feature 8 helper — pure TLS ClientHello parser + JA3/JA4 fingerprinting.
 * Builds synthetic ClientHello records (no network) and verifies:
 *   - field parsing with GREASE, SNI, ALPN, groups, EC point formats, supported_versions
 *   - JA3 string + md5 hash, JA4 format/determinism, GREASE invariance
 *   - SNI/ALPN/version heuristics of JA4
 *   - malformed/truncated buffers return null and never throw; isGrease boundaries
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const tf = require('../src/utils/tls-fingerprint');

/* -------------------------------------------------------------------------- */
/* Synthetic ClientHello builder                                              */
/* -------------------------------------------------------------------------- */

function u16(value) {
  const buf = Buffer.alloc(2);
  buf.writeUInt16BE(value >>> 0, 0);
  return buf;
}

function u24(value) {
  return Buffer.from([(value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff]);
}

function ext(type, body) {
  return Buffer.concat([u16(type), u16(body.length), body]);
}

function sniExt(hosts) {
  const entries = hosts.map((host) => {
    const name = Buffer.from(host, 'utf8');
    const type = typeof host === 'object' && host.ip ? 1 : 0;
    return Buffer.concat([Buffer.from([type]), u16(name.length), name]);
  });
  const list = Buffer.concat(entries);
  return ext(0x0000, Buffer.concat([u16(list.length), list]));
}

function sniHost(host) {
  const name = Buffer.from(host, 'utf8');
  const entry = Buffer.concat([Buffer.from([0]), u16(name.length), name]);
  return ext(0x0000, Buffer.concat([u16(entry.length), entry]));
}

function groupsExt(groups) {
  const body = Buffer.concat(groups.map(u16));
  return ext(0x000a, Buffer.concat([u16(body.length), body]));
}

function ecFormatsExt(formats) {
  return ext(0x000b, Buffer.concat([Buffer.from([formats.length]), Buffer.from(formats)]));
}

function alpnExt(protocols) {
  const parts = protocols.map((p) => {
    const b = Buffer.from(p, 'latin1');
    return Buffer.concat([Buffer.from([b.length]), b]);
  });
  const body = Buffer.concat(parts);
  return ext(0x0010, Buffer.concat([u16(body.length), body]));
}

function sigAlgsExt(schemes) {
  const body = Buffer.concat(schemes.map(u16));
  return ext(0x000d, Buffer.concat([u16(body.length), body]));
}

function versionsExt(versions) {
  const body = Buffer.concat(versions.map(u16));
  return ext(0x002b, Buffer.concat([Buffer.from([body.length]), body]));
}

const GREASE = [0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa];

function clientHello({
  ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f],
  extensions = [],
  legacyVersion = 0x0303,
  recordVersion = 0x0301,
  sessionId = Buffer.alloc(0),
  compression = [0],
  random = Buffer.alloc(32, 7),
} = {}) {
  const cipherBuf = Buffer.concat(ciphers.map(u16));
  const extBuf = Buffer.concat(extensions);
  const body = Buffer.concat([
    u16(legacyVersion),
    random,
    Buffer.from([sessionId.length]),
    sessionId,
    u16(cipherBuf.length),
    cipherBuf,
    Buffer.from([compression.length]),
    Buffer.from(compression),
    u16(extBuf.length),
    extBuf,
  ]);
  const hs = Buffer.concat([Buffer.from([0x01]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([0x16]), u16(recordVersion), u16(hs.length), hs]);
}

function defaultExtensions() {
  return [
    sniHost('example.test'),
    groupsExt([0x001d, 0x0017, 0x0018]),
    ecFormatsExt([0]),
    alpnExt(['h2', 'http/1.1']),
    sigAlgsExt([0x0403, 0x0804]),
    versionsExt([0x0304, 0x0303]),
  ];
}

function md5(text) {
  return crypto.createHash('md5').update(text).digest('hex');
}

const FIXTURE = clientHello({ extensions: defaultExtensions() });
const FIXTURE_JA3 = '771,4865-4866-4867-49195-49199,0-10-11-16-13-43,29-23-24,0';
const FIXTURE_JA3_HASH = 'b0bda3caf5a18d144c304633f18d441f';
const FIXTURE_JA4 = 't13d0506h2_e133e205ac38_0d228ea83c36';

/* -------------------------------------------------------------------------- */
/* Parsing                                                                    */
/* -------------------------------------------------------------------------- */

test('tls: parseClientHello extracts every supported field of the fixture', () => {
  const parsed = tf.parseClientHello(FIXTURE);
  assert.deepEqual(parsed, {
    recordVersion: 0x0301,
    clientVersion: 0x0303,
    sni: 'example.test',
    alpn: ['h2', 'http/1.1'],
    cipherSuites: [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f],
    extensions: [0x0000, 0x000a, 0x000b, 0x0010, 0x000d, 0x002b],
    supportedGroups: [29, 23, 24],
    ecPointFormats: [0],
    supportedVersions: [0x0304, 0x0303],
    signatureAlgorithms: [0x0403, 0x0804],
    compressionMethods: [0],
  });
  assert.equal(FIXTURE.length, 136);

  // Determinism and Uint8Array views (with a byte offset) are accepted.
  assert.deepEqual(tf.parseClientHello(FIXTURE), parsed);
  const padded = new Uint8Array(FIXTURE.length + 4);
  padded.set(FIXTURE, 2);
  const view = padded.subarray(2, 2 + FIXTURE.length);
  assert.deepEqual(tf.parseClientHello(view), parsed);
  assert.deepEqual(tf.parseClientHello(new Uint8Array(FIXTURE)), parsed);
});

test('tls: parseClientHello handles SNI normalization, session id, compression and empty extensions', () => {
  const withUpper = clientHello({
    extensions: [sniHost('Example.TEST.'), versionsExt([0x0304])],
    sessionId: Buffer.from([1, 2, 3, 4]),
    compression: [1, 0],
    recordVersion: 0x0303,
    legacyVersion: 0x0303,
  });
  const parsed = tf.parseClientHello(withUpper);
  assert.equal(parsed.sni, 'example.test');
  assert.equal(parsed.recordVersion, 0x0303);
  assert.equal(parsed.clientVersion, 0x0303);
  assert.deepEqual(parsed.compressionMethods, [1, 0]);
  assert.deepEqual(parsed.supportedVersions, [0x0304]);

  // No extensions block at all: parser returns the base fields with empty lists.
  const cipherBuf = Buffer.concat([u16(0x1301)].map((b) => b));
  const body = Buffer.concat([
    u16(0x0303),
    Buffer.alloc(32, 1),
    Buffer.from([0]),
    u16(cipherBuf.length),
    cipherBuf,
    Buffer.from([1, 0]),
  ]);
  const hs = Buffer.concat([Buffer.from([0x01]), u24(body.length), body]);
  const noExt = Buffer.concat([Buffer.from([0x16]), u16(0x0301), u16(hs.length), hs]);
  const minimal = tf.parseClientHello(noExt);
  assert.deepEqual(minimal, {
    recordVersion: 0x0301,
    clientVersion: 0x0303,
    sni: null,
    alpn: [],
    cipherSuites: [0x1301],
    extensions: [],
    supportedGroups: [],
    ecPointFormats: [],
    supportedVersions: [],
    signatureAlgorithms: [],
    compressionMethods: [0],
  });
  assert.equal(tf.computeJa3(noExt).ja3, '771,4865,,,');
  assert.equal(tf.computeJa4(noExt), `t12i0100${'00'}_${sha12('1301')}_${sha12('')}`);
});

function sha12(text) {
  return crypto.createHash('sha256').update(text).digest('hex').slice(0, 12);
}

test('tls: parseClientHello tolerates malformed extension bodies and odd cipher lists', () => {
  const extensions = [
    ext(0x0000, Buffer.from([0xff, 0xff])), // SNI list length beyond data
    ext(0x000a, Buffer.from([0x00])), // groups truncated length
    ext(0x000b, Buffer.from([0x05, 0x00])), // EC formats claims 5, only 1 byte
    ext(0x0010, Buffer.from([0x00, 0x08, 0x02, 0x68, 0x32])), // ALPN claims more than present
    ext(0x002b, Buffer.from([0x04, 0x03])), // supported_versions odd list
    ext(0x0010, Buffer.from([])), // empty ALPN
    ext(0x0043, Buffer.from([1, 2, 3])), // unknown extension (supported_versions)
    ext(0x002b, Buffer.from([0x02, 0x03, 0x04])), // newer supported_versions
  ];
  const hello = clientHello({ extensions, ciphers: [0x1301, 0x1302, 0x1303] }); // odd trailing? 3 entries = 6 bytes
  const parsed = tf.parseClientHello(hello);
  assert.ok(parsed);
  assert.equal(parsed.sni, null);
  assert.deepEqual(parsed.ecPointFormats, [0]);
  assert.deepEqual(parsed.alpn, ['h2']);
  assert.deepEqual(parsed.supportedVersions, [0x0304]);
  assert.deepEqual(parsed.cipherSuites, [0x1301, 0x1302, 0x1303]);

  // Odd cipher length: the trailing byte is ignored rather than crashing.
  const oddCipherBody = Buffer.concat([
    u16(0x0303),
    Buffer.alloc(32, 2),
    Buffer.from([0]),
    u16(3),
    Buffer.from([0x13, 0x01, 0x99]),
    Buffer.from([1, 0]),
    u16(0),
  ]);
  const hs = Buffer.concat([Buffer.from([0x01]), u24(oddCipherBody.length), oddCipherBody]);
  const odd = Buffer.concat([Buffer.from([0x16]), u16(0x0301), u16(hs.length), hs]);
  assert.deepEqual(tf.parseClientHello(odd).cipherSuites, [0x1301]);

  // A truncated extension (length beyond the extension block) keeps the id and stops.
  const truncExtBuf = Buffer.concat([u16(0x0000), u16(100), Buffer.from('short')]);
  const body2 = Buffer.concat([
    u16(0x0303),
    Buffer.alloc(32, 3),
    Buffer.from([0]),
    u16(2),
    u16(0x1301),
    Buffer.from([1, 0]),
    u16(truncExtBuf.length),
    truncExtBuf,
  ]);
  const hs2 = Buffer.concat([Buffer.from([0x01]), u24(body2.length), body2]);
  const truncExt = Buffer.concat([Buffer.from([0x16]), u16(0x0301), u16(hs2.length), hs2]);
  const parsedTrunc = tf.parseClientHello(truncExt);
  assert.deepEqual(parsedTrunc.extensions, [0x0000]);
  assert.equal(parsedTrunc.sni, null);
});

/* -------------------------------------------------------------------------- */
/* JA3                                                                        */
/* -------------------------------------------------------------------------- */

test('tls: computeJa3 returns exact JA3 string and md5 hash', () => {
  const result = tf.computeJa3(FIXTURE);
  assert.deepEqual(result, { ja3: FIXTURE_JA3, ja3Hash: FIXTURE_JA3_HASH });
  assert.equal(result.ja3Hash, md5(FIXTURE_JA3));
  assert.match(result.ja3Hash, /^[0-9a-f]{32}$/);
  assert.deepEqual(tf.computeJa3(FIXTURE), result, 'deterministic');

  const parts = tf.ja3Parts(tf.parseClientHello(FIXTURE));
  assert.equal(parts.sslVersion, 771);
  assert.deepEqual(parts.ciphers, [4865, 4866, 4867, 49195, 49199]);
  assert.deepEqual(parts.extensions, [0, 10, 11, 16, 13, 43]);
  assert.deepEqual(parts.ellipticCurves, [29, 23, 24]);
  assert.deepEqual(parts.ecPointFormats, [0]);

  assert.deepEqual(tf.ja3FromClientHello(tf.parseClientHello(FIXTURE)), result);
  assert.equal(tf.hashJa3(FIXTURE_JA3), FIXTURE_JA3_HASH);
  assert.equal(tf.hashJa3(null), null);
  assert.equal(tf.hashJa3(undefined), null);
  assert.equal(tf.ja3Parts(null), null);
  assert.equal(tf.ja3Parts('x'), null);
  assert.equal(tf.ja3FromClientHello(null), null);
  assert.equal(tf.computeJa3(null), null);
  assert.equal(tf.computeJa3(Buffer.from('garbage')), null);
  // Minimal metadata object produces the canonical zero string.
  assert.equal(tf.ja3Parts({}).ja3, '0,,,,');
});

test('tls: JA3 strips GREASE from ciphers, extensions and curves but keeps point formats', () => {
  const greaseHello = clientHello({
    ciphers: [0x0a0a, 0x1301, 0x2a2a, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xfafa],
    extensions: [
      sniHost('example.test'),
      greaseExt(0x1a1a),
      groupsExt([0x2a2a, 0x001d, 0x0017, 0x0018, 0x6a6a]),
      ecFormatsExt([0, 1]),
      alpnExt(['h2', 'http/1.1']),
      sigAlgsExt([0x0403, 0x0804]),
      versionsExt([0x1a1a, 0x0304, 0x0303]),
      greaseExt(0x7a7a),
    ],
  });
  const plain = clientHello({
    ciphers: [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f],
    extensions: [
      sniHost('example.test'),
      groupsExt([0x001d, 0x0017, 0x0018]),
      ecFormatsExt([0, 1]),
      alpnExt(['h2', 'http/1.1']),
      sigAlgsExt([0x0403, 0x0804]),
      versionsExt([0x0304, 0x0303]),
    ],
  });
  function greaseExt(type) {
    return ext(type, Buffer.alloc(0));
  }

  const greaseParsed = tf.parseClientHello(greaseHello);
  assert.ok(greaseParsed.extensions.includes(0x1a1a), 'GREASE extension id still parsed');
  assert.ok(greaseParsed.cipherSuites.includes(0x0a0a), 'GREASE cipher appears in raw parse');

  assert.deepEqual(tf.computeJa3(greaseHello), tf.computeJa3(plain), 'GREASE invisible to JA3');
  const ja3 = tf.computeJa3(plain).ja3;
  assert.equal(ja3.includes('2570'), false);
  assert.equal(ja3.includes('10794'), false);
  assert.ok(ja3.endsWith(',0-1'));

  // JA4 is GREASE-invariant as well (ciphers, extensions, groups, versions).
  assert.equal(tf.computeJa4(greaseHello), tf.computeJa4(plain));
  assert.match(tf.computeJa4(plain), /^t13d0506h2_[0-9a-f]{12}_[0-9a-f]{12}$/);
});

test('tls: isGrease recognizes the RFC 8701 set and nothing else', () => {
  for (const value of GREASE) {
    assert.equal(tf.isGrease(value), true, `0x${value.toString(16)}`);
  }
  for (const value of [0x0000, 0x0a0b, 0x0b0a, 0x1301, 0x001d, 0xffff, -1, 1.5, NaN, '0x0a0a', null, undefined, {}, []]) {
    assert.equal(tf.isGrease(value), false, `not GREASE: ${String(value)}`);
  }
});

test('tls: isGrease rejects values wider than 16 bits', () => {
  assert.equal(tf.isGrease(0x0a0a0a), false);
  assert.equal(tf.isGrease(0x1000a0a), false);
});

/* -------------------------------------------------------------------------- */
/* JA4                                                                        */
/* -------------------------------------------------------------------------- */

test('tls: computeJa4 matches the documented format and exact fixture value', () => {
  const ja4 = tf.computeJa4(FIXTURE);
  assert.equal(ja4, FIXTURE_JA4);
  assert.match(ja4, /^t13d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}$/);
  assert.equal(tf.computeJa4(FIXTURE), ja4, 'deterministic');
  assert.equal(tf.ja4FromClientHello(tf.parseClientHello(FIXTURE)), ja4);
  assert.equal(tf.computeJa4(null), null);
  assert.equal(tf.computeJa4(Buffer.from('nope')), null);
  assert.equal(tf.ja4FromClientHello(null), null);
  assert.equal(tf.ja4FromClientHello('str'), null);

  // Cipher part hashes ascending-sorted 4-hex ciphers, 12 hex chars.
  const sorted = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f].map((v) => v.toString(16).padStart(4, '0')).join(',');
  assert.equal(ja4.split('_')[1], sha12(sorted));
  // Extension part excludes SNI (0x0000) and ALPN (0x0010).
  const extSorted = [10, 11, 13, 43].map((v) => v.toString(16).padStart(4, '0')).join(',');
  assert.equal(ja4.split('_')[2], sha12(extSorted));
});

test('tls: JA4 version mapping and SNI flag', () => {
  const helloFor = ({ legacyVersion, versions, sni, alpn }) =>
    clientHello({
      legacyVersion,
      extensions: [
        ...(sni === undefined ? [] : [sniHost(sni)]),
        ...(alpn === undefined ? [] : [alpnExt(alpn)]),
        ...(versions === undefined ? [] : [versionsExt(versions)]),
      ],
    });

  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0304, 0x0303], sni: 'a.test' })).startsWith('t13d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0303], sni: 'a.test' })).startsWith('t12d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0302], sni: 'a.test' })).startsWith('t11d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0301], sni: 'a.test' })).startsWith('t10d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0300], sni: 'a.test' })).startsWith('ts3d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x7f17], sni: 'a.test' })).startsWith('t00d'));

  // No supported_versions extension: the legacy ClientHello version is used.
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, sni: 'a.test' })).startsWith('t12d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0301, sni: 'a.test' })).startsWith('t10d'));
  // Highest non-GREASE version wins; GREASE-only falls back to legacy version.
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0301, versions: [0x4a4a], sni: 'a.test' })).startsWith('t10d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0301, versions: [0x6a6a, 0x0303, 0x0304, 0x7a7a], sni: 'a.test' })).startsWith('t13d'));

  // SNI flag: 'd' for DNS names, 'i' when absent or an IP literal.
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0304], sni: 'a.test' })).startsWith('t13d'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0304] })).startsWith('t13i'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0304], sni: '127.0.0.1' })).startsWith('t13i'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0304], sni: '::1' })).startsWith('t13i'));
  assert.ok(tf.computeJa4(helloFor({ legacyVersion: 0x0303, versions: [0x0304], sni: '2001:db8::1' })).startsWith('t13i'));

  // Counts are 2-digit zero padded; algo is two lowercase alphanumeric chars.
  assert.equal(tf.ja4Version({ supportedVersions: [0x0304] }), '13');
  assert.equal(tf.ja4Version({ supportedVersions: [], clientVersion: 0x0301 }), '10');
  assert.equal(tf.ja4Version({}), '00');
});

test('tls: JA4 ALPN code uses first+last lowercase alphanumeric of first protocol', () => {
  const withAlpn = (alpn) => tf.computeJa4(clientHello({ extensions: alpn === null ? [] : [alpnExt(alpn)] }));
  assert.ok(withAlpn(['h2']).includes('h2_'));
  assert.ok(withAlpn(['h2', 'http/1.1']).includes('h2_'));
  assert.ok(withAlpn(['http/1.1', 'h2']).includes('h1_'));
  assert.ok(withAlpn(['http/1.0']).includes('h0_'));
  assert.ok(withAlpn(['x']).includes('xx_'), 'single char repeats');
  assert.ok(withAlpn(['2']).includes('22_'));
  assert.ok(withAlpn(['h2c']).includes('hc_'));
  assert.ok(withAlpn(null).includes('00_'));
  assert.ok(withAlpn(['', 'h2']).includes('h2_'), 'zero-length ALPN entries are skipped when parsing');
  // Non-alphanumeric first/last chars map to '0'.
  const alpnCodeOf = (alpn) =>
    tf.ja4FromClientHello({ supportedVersions: [0x0304], sni: 'a.test', alpn }).split('_')[0].slice(-2);
  assert.equal(alpnCodeOf(['foo!']), 'f0');
  assert.equal(alpnCodeOf(['-foo']), '0o');
  assert.equal(alpnCodeOf(['!']), '00');
  assert.equal(alpnCodeOf([]), '00');
  assert.equal(alpnCodeOf(['ABC']), 'ac', 'lowercases before picking chars');
  assert.equal(alpnCodeOf(['']), '00');
});

test('tls: JA4 extension hash ignores SNI/ALPN while counts and prefix still reflect them', () => {
  const base = [groupsExt([0x001d]), ecFormatsExt([0]), sigAlgsExt([0x0403]), versionsExt([0x0304])];
  const withSniAlpn = [...base, sniHost('example.test'), alpnExt(['h2'])];
  const h1 = clientHello({ extensions: base });
  const h2 = clientHello({ extensions: withSniAlpn });
  const j1 = tf.computeJa4(h1);
  const j2 = tf.computeJa4(h2);
  const [prefix1, c1, e1] = j1.split('_');
  const [prefix2, c2, e2] = j2.split('_');
  assert.equal(c1, c2, 'same ciphers');
  assert.equal(e1, e2, 'SNI and ALPN excluded from extension hash');
  assert.equal(prefix1.slice(0, 3), 't13');
  assert.equal(prefix1.slice(3, 4), 'i');
  assert.equal(prefix2.slice(3, 4), 'd');
  assert.equal(prefix1.slice(4, 6), '05');
  assert.equal(prefix2.slice(4, 6), '05');
  assert.equal(prefix1.slice(6, 8), '04');
  assert.equal(prefix2.slice(6, 8), '06');
  assert.equal(prefix1.slice(-2), '00');
  assert.equal(prefix2.slice(-2), 'h2');
});

/* -------------------------------------------------------------------------- */
/* Malformed input                                                            */
/* -------------------------------------------------------------------------- */

test('tls: parseClientHello rejects malformed records and never throws', () => {
  const invalidInputs = [
    null, undefined, 'string', 42, true, {}, [], [0x16],
    Buffer.alloc(0), Buffer.alloc(8, 0x16), Buffer.from([0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00]),
  ];
  for (const input of invalidInputs) {
    assert.doesNotThrow(() => tf.parseClientHello(input));
    assert.equal(tf.parseClientHello(input), null, `rejects ${String(input)}`);
    assert.equal(tf.computeJa3(input), null);
    assert.equal(tf.computeJa4(input), null);
  }

  // Wrong content type / handshake type / version fields.
  const wrongType = Buffer.from(FIXTURE);
  wrongType[0] = 0x17;
  assert.equal(tf.parseClientHello(wrongType), null);
  const wrongHs = Buffer.from(FIXTURE);
  wrongHs[5] = 0x02;
  assert.equal(tf.parseClientHello(wrongHs), null);
  const shortHs = Buffer.from(FIXTURE);
  shortHs[8] = 10;
  assert.equal(tf.parseClientHello(shortHs), null, 'handshake length < 34');
  const hugeRecord = Buffer.from(FIXTURE);
  hugeRecord.writeUInt16BE(0xffff, 3);
  assert.equal(tf.parseClientHello(hugeRecord), null, 'record length beyond buffer');
  const smallRecord = Buffer.from(FIXTURE);
  smallRecord.writeUInt16BE(3, 3);
  assert.equal(tf.parseClientHello(smallRecord), null, 'record length < 4');
  const hsBeyondRecord = Buffer.from(FIXTURE);
  hsBeyondRecord[8] = 0xff;
  hsBeyondRecord[7] = 0xff;
  assert.equal(tf.parseClientHello(hsBeyondRecord), null, 'handshake length beyond record');
  // Session id length beyond the handshake.
  const badSession = Buffer.from(FIXTURE);
  badSession[9 + 2 + 32] = 0xff;
  assert.equal(tf.parseClientHello(badSession), null);
});

test('tls: raw truncations at every byte boundary return null without throwing', () => {
  for (let len = 0; len < FIXTURE.length; len += 1) {
    const prefix = FIXTURE.subarray(0, len);
    let result;
    assert.doesNotThrow(() => {
      result = tf.parseClientHello(prefix);
    }, `length ${len}`);
    assert.equal(result, null, `raw prefix of ${len} bytes`);
  }
  assert.ok(tf.parseClientHello(FIXTURE), 'full buffer parses');
});

test('tls: self-consistent shortened ClientHellos never throw (null below 49 body bytes)', () => {
  const body = FIXTURE.subarray(9);
  for (let bodyLen = 0; bodyLen <= body.length; bodyLen += 1) {
    const header = Buffer.from(FIXTURE.subarray(0, 9));
    header[6] = (bodyLen >> 16) & 0xff;
    header[7] = (bodyLen >> 8) & 0xff;
    header[8] = bodyLen & 0xff;
    header.writeUInt16BE(bodyLen + 4, 3);
    const adjusted = Buffer.concat([header, body.subarray(0, bodyLen)]);
    let result;
    assert.doesNotThrow(() => {
      result = tf.parseClientHello(adjusted);
    }, `adjusted body length ${bodyLen}`);
    if (bodyLen < 49) {
      assert.equal(result, null, `body length ${bodyLen} is too short to hold the hello`);
    } else if (result !== null) {
      assert.equal(typeof result, 'object');
      assert.ok(result.clientVersion === 0x0303);
    }
  }
  // Full adjusted copy equals the fixture parse.
  assert.deepEqual(tf.parseClientHello(Buffer.from(FIXTURE)), tf.parseClientHello(FIXTURE));
});

test('tls: deterministic fuzz garbage never throws', () => {
  let state = 0x12345678;
  const next = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state;
  };
  for (let i = 0; i < 300; i += 1) {
    const len = next() % 160;
    const buf = Buffer.alloc(len);
    for (let j = 0; j < len; j += 1) buf[j] = next() & 0xff;
    if (len > 0 && i % 2 === 0) buf[0] = 0x16;
    if (len > 5 && i % 3 === 0) buf[5] = 0x01;
    let parsed;
    let ja3;
    let ja4;
    assert.doesNotThrow(() => {
      parsed = tf.parseClientHello(buf);
      ja3 = tf.computeJa3(buf);
      ja4 = tf.computeJa4(buf);
    });
    if (parsed === null) {
      assert.equal(ja3, null);
      assert.equal(ja4, null);
    } else {
      assert.ok(ja3 && typeof ja3.ja3 === 'string' && /^[0-9a-f]{32}$/.test(ja3.ja3Hash));
      assert.match(ja4, /^t(?:13|12|11|10|s3|00)[di]\d{2}\d{2}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/);
    }
  }
});
