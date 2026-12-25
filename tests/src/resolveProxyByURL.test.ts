import * as assert from 'assert';
import { spawnSync } from 'child_process';
import * as https from 'https';
import * as path from 'path';
import { createHttpPatch, createProxyResolver, getOrLoadAdditionalCertificates, loadSystemCertificates, Log, LogLevel, ProxyAgentParams, resetCaches } from '../../src';

function createParams(overrides: Partial<ProxyAgentParams>): ProxyAgentParams {
	const noop = () => { };
	return {
		resolveProxy: async () => undefined,
		getProxyURL: () => undefined,
		getProxySupport: () => 'override',
		getNoProxyConfig: () => [],
		isAdditionalFetchSupportEnabled: () => true,
		isWebSocketPatchEnabled: () => true,
		addCertificatesV1: () => false,
		addCertificatesV2: () => false,
		loadSystemCertificatesFromNode: () => false,
		loadAdditionalCertificates: async () => [],
		log: { trace: noop, debug: noop, info: noop, warn: noop, error: noop },
		getLogLevel: () => LogLevel.Off,
		proxyResolveTelemetry: noop,
		isUseHostProxyEnabled: () => true,
		env: {},
		...overrides,
	};
}

describe('resolveProxyByURL', function () {
	it('preloads Node.js system certificates on macOS and Windows', async function () {
		if (process.platform !== 'darwin' && process.platform !== 'win32') {
			this.skip();
		}

		resetCaches();
		const debugMessages: string[] = [];
		const log: Log = {
			trace: () => { },
			debug: message => debugMessages.push(message),
			info: () => { },
			warn: () => { },
			error: () => { },
		};
		const params = createParams({
			addCertificatesV1: () => true,
			loadSystemCertificatesFromNode: () => true,
			loadAdditionalCertificates: () => loadSystemCertificates({
				loadSystemCertificatesFromNode: () => true,
				log,
			}),
			log,
		});
		try {
			createProxyResolver(params);
			const startedDuringResolverCreation = debugMessages.includes('ProxyResolver#loadSystemCertificates starting worker');
			await getOrLoadAdditionalCertificates(params);
			assert.deepStrictEqual({
				startedDuringResolverCreation,
				finishedLoadingSystemCertificates: debugMessages.some(message => message.startsWith('ProxyResolver#loadSystemCertificates from Node.js count')),
			}, {
				startedDuringResolverCreation: true,
				finishedLoadingSystemCertificates: true,
			});
		} finally {
			resetCaches();
		}
	});

	it('reports localhost as a direct connection', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({}));
		assert.deepStrictEqual(await resolveProxyByURL('http://localhost:3000/'), {
			url: undefined, type: 'DIRECT', source: 'localhost', result: 'DIRECT',
		});
	});

	it('reports IPv6 loopback addresses as a direct connection', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			getProxyURL: () => 'http://proxy.example.com:8080',
		}));
		const direct = { url: undefined, type: 'DIRECT', source: 'localhost', result: 'DIRECT' };
		assert.deepStrictEqual([
			await resolveProxyByURL('http://[::1]:3000/'),
			await resolveProxyByURL('http://[::ffff:127.0.0.1]:3000/'),
		], [direct, direct]);
	});

	it('caches system results per scheme, host and port', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			resolveProxy: async url => `PROXY ${new URL(url).port || 'default'}.example.com:8080`,
		}));
		assert.deepStrictEqual([
			(await resolveProxyByURL('https://example.com/a?q#h')).result,
			(await resolveProxyByURL('https://example.com:8443/a')).result,
			(await resolveProxyByURL('https://example.com/b')),
		], [
			'PROXY default.example.com:8080',
			'PROXY 8443.example.com:8080',
			{ url: 'http://default.example.com:8080', type: 'PROXY', source: 'system_cached', result: 'PROXY default.example.com:8080' },
		]);
	});

	for (const host of ['service.123', '[fe80::1%eth0]']) {
		it(`resolves ${host}, which WHATWG URL rejects`, async function () {
			const { resolveProxyByURL } = createProxyResolver(createParams({
				getProxyURL: () => 'http://proxy.example.com:8080',
			}));
			assert.strictEqual((await resolveProxyByURL(`http://${host}/`)).url, 'http://proxy.example.com:8080');

			const { resolveProxyByURL: resolveSystem } = createProxyResolver(createParams({
				resolveProxy: async url => `PROXY ${url.includes(':8443/') ? '8443' : 'default'}.example.com:8080`,
			}));
			const results = [];
			for (const url of [`https://${host}/a`, `https://${host}:8443/a`, `https://${host}/b`]) {
				const { result, source } = await resolveSystem(url);
				results.push([result, source]);
			}
			assert.deepStrictEqual(results, [
				['PROXY default.example.com:8080', 'system'],
				['PROXY 8443.example.com:8080', 'system'],
				['PROXY default.example.com:8080', 'system_cached'],
			]);
		});
	}

	it('keeps the case of IPv6 zone identifiers, which can be case-sensitive', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			resolveProxy: async url => `PROXY ${url.includes('%EN0') ? 'upper' : 'lower'}.example.com:8080`,
		}));
		assert.deepStrictEqual([
			(await resolveProxyByURL('http://[FE80::1%EN0]/')).result,
			(await resolveProxyByURL('http://[fe80::1%en0]/')).result,
		], ['PROXY upper.example.com:8080', 'PROXY lower.example.com:8080']);
	});

	it('applies no-proxy entries to hostnames WHATWG URL rejects', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			getProxyURL: () => 'http://proxy.example.com:8080',
			getNoProxyConfig: () => ['service.123:8443'],
		}));
		assert.deepStrictEqual([
			(await resolveProxyByURL('https://user:pass@Service.123:8443/')).source,
			(await resolveProxyByURL('https://service.123/')).source,
		], ['noProxyConfig', 'setting']);
	});

	for (const addCertificatesV1 of [false, true]) {
		it(`fails the request when the URL cannot be parsed (addCertificatesV1: ${addCertificatesV1})`, async function () {
			const params = createParams({
				getProxySupport: () => 'override',
				addCertificatesV1: () => addCertificatesV1,
				loadAdditionalCertificates: async () => [],
			});
			const request = createHttpPatch(params, https, createProxyResolver(params).resolveProxyWithRequest).request as typeof https.request;
			const err = await new Promise<NodeJS.ErrnoException>((resolve, reject) => {
				request({ hostname: 'not a host', path: '/' }, () => reject(new Error('Unexpected response')))
					.on('error', resolve)
					.end();
			});
			assert.strictEqual(err.code, 'ERR_INVALID_URL');
		});
	}

	for (const [kind, createNoProxyParams] of [
		['http.noProxy', (noProxy: string) => ({ getNoProxyConfig: () => [noProxy] })],
		['NO_PROXY', (noProxy: string) => ({ env: { NO_PROXY: noProxy } })],
	] as [string, (noProxy: string) => Partial<ProxyAgentParams>][]) {
		it(`matches IPv4 addresses in ${kind} in any notation, keeping suffix and port matching`, async function () {
			const bypassed = async (noProxy: string, url: string) => {
				const { resolveProxyByURL } = createProxyResolver(createParams({
					getProxyURL: () => 'http://proxy.example.com:8080',
					...createNoProxyParams(noProxy),
				}));
				return (await resolveProxyByURL(url)).type === 'DIRECT';
			};
			const expected: [string, string, boolean][] = [
				['192.168.001.001', 'http://192.168.001.001/', true],
				['192.168.001.001', 'http://192.168.1.1/', true],
				['192.168.1.1', 'http://192.168.001.001/', true],
				['192.168.001.001', 'http://192.168.1.2/', false],
				['0x0a.0.0.1:8443', 'https://0x0a.0.0.1:8443/', true],
				['0x0a.0.0.1:8443', 'https://0x0a.0.0.1/', false],
				['123', 'http://service.123/', true],
				['0.1', 'http://10.0.0.1/', true],
				['example.com', 'http://a.example.com/', true],
				['example.com', 'http://notexample.com/', false],
				['168.001.001', 'http://192.168.001.001/', true],
				['192.168.1.1/24', 'http://192.168.1.1/', false],
				['user@192.168.1.1', 'http://192.168.1.1/', false],
				['example.com:08443', 'https://example.com:08443/', true],
				['example.com:08443', 'https://example.com:8443/', true],
				['xn--bcher-kva.123', 'http://BÜCHER.123/', true],
			];
			const actual = [];
			for (const [noProxy, url] of expected) {
				actual.push([noProxy, url, await bypassed(noProxy, url)]);
			}
			assert.deepStrictEqual(actual, expected);
		});
	}

	it('does not emit the url.parse() deprecation warning (DEP0169)', function () {
		const script = `require('./src').createProxyResolver({ ${[
			'getProxyURL: () => undefined',
			'getNoProxyConfig: () => []',
			'addCertificatesV1: () => false',
			'loadSystemCertificatesFromNode: () => false',
			'log: { debug() { }, error() { } }',
			'isUseHostProxyEnabled: () => true',
			'resolveProxy: async () => "DIRECT"',
			'env: {}',
		].join(', ')} }).resolveProxyByURL('https://example.com/');`;
		this.timeout(20000); // Starting a Node.js process with ts-node can take a few seconds in CI.
		// Before Node.js 24, DEP0169 is only emitted with --pending-deprecation.
		const { status, stderr } = spawnSync(process.execPath, ['--pending-deprecation', '-r', 'ts-node/register', '-e', script], {
			cwd: path.join(__dirname, '..', '..'),
			env: { ...process.env, TS_NODE_TRANSPILE_ONLY: 'true' }, // The test run already type-checks the source.
			encoding: 'utf8',
		});
		assert.strictEqual(status, 0, stderr);
		assert.doesNotMatch(stderr, /DEP0169/); // Other warnings, e.g., from dependencies, are not of interest.
	});

	it('reports the http.proxy setting source', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			getProxyURL: () => 'http://proxy.example.com:8080',
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: 'http://proxy.example.com:8080', type: 'PROXY', source: 'setting', result: 'PROXY proxy.example.com:8080',
		});
	});

	it('reports the environment variable source', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			env: { https_proxy: 'https://envproxy.example.com:3128' },
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: 'https://envproxy.example.com:3128', type: 'HTTPS', source: 'env', result: 'HTTPS envproxy.example.com:3128',
		});
	});

	it('honors the no_proxy environment variable', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			env: { https_proxy: 'https://envproxy.example.com:3128', no_proxy: 'example.com' },
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: undefined, type: 'DIRECT', source: 'noProxyEnv', result: 'DIRECT',
		});
	});

	it('honors the http.noProxy setting over env variables', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			env: { https_proxy: 'https://envproxy.example.com:3128' },
			getNoProxyConfig: () => ['example.com'],
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: undefined, type: 'DIRECT', source: 'noProxyConfig', result: 'DIRECT',
		});
	});

	it('reports the system/PAC source with the resolved type', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			resolveProxy: async () => 'SOCKS socksproxy.example.com:1080',
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: 'socks://socksproxy.example.com:1080', type: 'SOCKS', source: 'system', result: 'SOCKS socksproxy.example.com:1080',
		});
	});

	it('preserves the unnormalized SOCKS5 and HTTP scheme tokens', async function () {
		const socks5 = createProxyResolver(createParams({
			resolveProxy: async () => 'SOCKS5 socksproxy.example.com:1080',
		}));
		assert.deepStrictEqual(await socks5.resolveProxyByURL('https://example.com/'), {
			url: 'socks://socksproxy.example.com:1080', type: 'SOCKS5', source: 'system', result: 'SOCKS5 socksproxy.example.com:1080',
		});
		const http = createProxyResolver(createParams({
			resolveProxy: async () => 'HTTP proxy.example.com:8080',
		}));
		assert.deepStrictEqual(await http.resolveProxyByURL('https://example.com/'), {
			url: 'http://proxy.example.com:8080', type: 'HTTP', source: 'system', result: 'HTTP proxy.example.com:8080',
		});
	});

	it('reports a direct connection resolved by the system', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			resolveProxy: async () => 'DIRECT',
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: undefined, type: 'DIRECT', source: 'system', result: 'DIRECT',
		});
	});

	it('reports EMPTY when the system resolver returns nothing', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			resolveProxy: async () => undefined,
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: undefined, type: 'EMPTY', source: 'system', result: undefined,
		});
	});

	it('reports UNRECOGNIZED when the system result has no known scheme', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			resolveProxy: async () => 'BOGUS proxy.example.com:9999',
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: undefined, type: 'UNRECOGNIZED', source: 'system', result: 'BOGUS proxy.example.com:9999',
		});
	});

	it('keeps the fallback entries of a system result', async function () {
		const result = 'PROXY proxy1.example.com:8080; HTTPS proxy2.example.com:8443; DIRECT';
		const { resolveProxyByURL } = createProxyResolver(createParams({
			resolveProxy: async () => result,
		}));
		assert.deepStrictEqual([
			await resolveProxyByURL('https://example.com/'),
			await resolveProxyByURL('https://example.com/other'),
		], [
			{ url: 'http://proxy1.example.com:8080', type: 'PROXY', source: 'system', result },
			{ url: 'http://proxy1.example.com:8080', type: 'PROXY', source: 'system_cached', result },
		]);
	});
	it('formats proxies from the http.proxy setting as Electron does in the result', async function () {
		const resolve = async (proxyURL: string) => {
			const { url, result } = await createProxyResolver(createParams({ getProxyURL: () => proxyURL })).resolveProxyByURL('https://example.com/');
			return { url, result };
		};
		assert.deepStrictEqual({
			credentials: await resolve('http://user:pass@Proxy.Example.com:8080/'),
			defaultHttpPort: await resolve('http://proxy.example.com'),
			defaultHttpsPort: await resolve('https://proxy.example.com/path?query#fragment'),
			ipv6: await resolve('http://[::1]:3128'),
			socks5: await resolve('socks5h://user@socks.example.com'),
			socks4: await resolve('socks4://socks.example.com:1081'),
			malformed: await resolve('http://proxy.example.com:99999'),
		}, {
			credentials: { url: 'http://user:pass@Proxy.Example.com:8080/', result: 'PROXY proxy.example.com:8080' },
			defaultHttpPort: { url: 'http://proxy.example.com', result: 'PROXY proxy.example.com:80' },
			defaultHttpsPort: { url: 'https://proxy.example.com/path?query#fragment', result: 'HTTPS proxy.example.com:443' },
			ipv6: { url: 'http://[::1]:3128', result: 'PROXY [::1]:3128' },
			socks5: { url: 'socks://user@socks.example.com', result: 'SOCKS5 socks.example.com:1080' },
			socks4: { url: 'socks4a://socks.example.com:1081', result: 'SOCKS socks.example.com:1081' },
			malformed: { url: 'http://proxy.example.com:99999', result: 'DIRECT' },
		});
	});

	it('formats proxies from environment variables as Electron does in the result, but keeps system results', async function () {
		const env = createProxyResolver(createParams({
			env: { https_proxy: 'https://jane%40corp.example.com:p@ss@envproxy.example.com:3128/' },
		}));
		const system = createProxyResolver(createParams({
			resolveProxy: async () => 'PROXY user@proxy1.example.com:8080; HTTPS proxy2.example.com:8443; DIRECT',
		}));
		assert.deepStrictEqual([
			await env.resolveProxyByURL('https://example.com/'),
			await system.resolveProxyByURL('https://example.com/'),
		], [
			{ url: 'https://jane%40corp.example.com:p@ss@envproxy.example.com:3128/', type: 'HTTPS', source: 'env', result: 'HTTPS envproxy.example.com:3128' },
			{ url: 'http://user@proxy1.example.com:8080', type: 'PROXY', source: 'system', result: 'PROXY user@proxy1.example.com:8080; HTTPS proxy2.example.com:8443; DIRECT' },
		]);
	});
	it('reports remote when host proxy resolution is disabled', async function () {
		const { resolveProxyByURL } = createProxyResolver(createParams({
			isUseHostProxyEnabled: () => false,
		}));
		assert.deepStrictEqual(await resolveProxyByURL('https://example.com/'), {
			url: undefined, type: 'DIRECT', source: 'remote', result: 'DIRECT',
		});
	});
});
