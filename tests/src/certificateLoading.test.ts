import * as assert from 'assert';
import * as tls from 'tls';
import { getOrLoadAdditionalCertificates, loadSystemCertificates, Log, LogLevel, ProxyAgentParams, resetCaches } from '../../src';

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

	it('starts a single worker for concurrent Node.js system certificate loads on macOS and Windows', async function () {
		if (process.platform !== 'darwin' && process.platform !== 'win32') {
			this.skip();
		}

		const debugMessages: string[] = [];
		const noop = () => { };
		const log: Log = { trace: noop, debug: message => debugMessages.push(message), info: noop, warn: noop, error: noop };
		const params = { loadSystemCertificatesFromNode: () => true, log };

		const first = loadSystemCertificates(params);
		const second = loadSystemCertificates(params);
		assert.strictEqual(second, first);
		const certs = await first;
		const systemCerts = new Set(tls.getCACertificates('system'));
		assert.deepStrictEqual({
			workerStarts: debugMessages.filter(message => message === 'ProxyResolver#loadSystemCertificates starting worker').length,
			loadedSystemCertificates: certs.length > 0 && certs.every(cert => systemCerts.has(cert)),
		}, {
			workerStarts: 1,
			loadedSystemCertificates: true,
		});
	});
});
