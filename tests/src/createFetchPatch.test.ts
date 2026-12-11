import * as assert from 'assert';
import * as http from 'http';
import { AddressInfo } from 'net';
import { createFetchPatch, LogLevel, ProxyAgentParams } from '../../src';

function createParams(): ProxyAgentParams {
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
	};
}

describe('createFetchPatch', function () {
	// https://github.com/microsoft/vscode/issues/352948
	it('fails once when the proxy closes the CONNECT request', async function () {
		let connectAttempts = 0;
		const proxy = http.createServer();
		proxy.on('connect', (_req, socket) => {
			connectAttempts++;
			socket.destroy();
		});
		await new Promise<void>(resolve => proxy.listen(0, '127.0.0.1', resolve));
		try {
			const proxyURL = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
			const patchedFetch = createFetchPatch(createParams(), globalThis.fetch, async () => proxyURL);
			await assert.rejects(
				patchedFetch('https://example.test/', { signal: AbortSignal.timeout(1000) }),
				(err: any) => err?.cause?.code === 'UND_ERR_PRX_CONN',
			);
			// Give a reconnect loop time to show up.
			await new Promise(resolve => setTimeout(resolve, 200));
			assert.strictEqual(connectAttempts, 1);
		} finally {
			proxy.close();
		}
	});
});
