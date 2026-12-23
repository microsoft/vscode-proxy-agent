import * as assert from 'assert';
import * as tls from 'tls';
import { getOrLoadAdditionalCertificates, Log, LogLevel, ProxyAgentParams, resetCaches } from '../../src';
import { readNodeSystemCertificates } from '../../src/systemCertificates';

function createParams(loadAdditionalCertificates: () => Promise<string[]>): ProxyAgentParams {
	const noop = () => { };
	return {
		resolveProxy: async () => undefined,
		getProxyURL: () => undefined,
		getProxySupport: () => 'override',
		isAdditionalFetchSupportEnabled: () => true,
		isWebSocketPatchEnabled: () => true,
		addCertificatesV1: () => true,
		addCertificatesV2: () => false,
		loadSystemCertificatesFromNode: () => true,
		loadAdditionalCertificates,
		log: { trace: noop, debug: noop, info: noop, warn: noop, error: noop },
		getLogLevel: () => LogLevel.Off,
		proxyResolveTelemetry: noop,
		isUseHostProxyEnabled: () => true,
		env: {},
	};
}

describe('certificate loading', function () {
	afterEach(() => resetCaches());

	it('retries loading additional certificates after a failure', async function () {
		let attempts = 0;
		const params = createParams(async () => {
			if (++attempts === 1) {
				throw new Error('Certificate loading failed');
			}
			return ['certificate'];
		});

		await assert.rejects(getOrLoadAdditionalCertificates(params), /Certificate loading failed/);
		assert.deepStrictEqual(await getOrLoadAdditionalCertificates(params), ['certificate']);
	});

	it('loads Node.js system certificates in a single worker for concurrent loads on macOS and Windows', async function () {
		if (process.platform !== 'darwin' && process.platform !== 'win32') {
			this.skip();
		}

		// The compiled package, because the worker's JavaScript file only exists next to the compiled loader.
		const compiled: typeof import('../../src') = require('../../out');
		const debugMessages: string[] = [];
		const problems: string[] = [];
		const noop = () => { };
		const log: Log = { trace: noop, debug: message => debugMessages.push(message), info: noop, warn: (...args) => problems.push(args.join(' ')), error: (...args) => problems.push(args.join(' ')) };
		const params = { loadSystemCertificatesFromNode: () => true, log };

		try {
			const first = compiled.loadSystemCertificates(params);
			const second = compiled.loadSystemCertificates(params);
			assert.strictEqual(second, first);
			const certs = await first;
			const systemCerts = new Set(tls.getCACertificates('system'));
			assert.deepStrictEqual({
				workerStarts: debugMessages.filter(message => message === 'ProxyResolver#loadSystemCertificates starting worker').length,
				problems,
				loadedSystemCertificates: certs.length > 0 && certs.every(cert => systemCerts.has(cert)),
			}, {
				workerStarts: 1,
				problems: [],
				loadedSystemCertificates: true,
			});
		} finally {
			compiled.resetCaches();
		}
	});

	it('falls back to the main thread when the system certificate worker times out', async function () {
		if (process.platform !== 'darwin' && process.platform !== 'win32') {
			this.skip();
		}

		const warnings: string[] = [];
		const noop = () => { };
		const log: Log = { trace: noop, debug: noop, info: noop, warn: (...args) => warnings.push(args.join(' ')), error: noop };

		const certs = await readNodeSystemCertificates(log, {
			workerPath: 'setInterval(() => {}, 1000);',
			workerOptions: { eval: true },
			timeoutMs: 100,
		});

		assert.deepStrictEqual({
			matchesSystemCerts: certs.length > 0 && certs.length === tls.getCACertificates('system').length,
			timedOut: warnings.some(warning => warning.includes('timed out after 100ms')),
		}, {
			matchesSystemCerts: true,
			timedOut: true,
		});
	});
});
