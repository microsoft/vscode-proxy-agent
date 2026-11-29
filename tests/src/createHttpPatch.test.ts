import * as assert from 'assert';
import * as http from 'http';
import * as net from 'net';
import { createHttpPatch, ProxyAgentParams } from '../../src';

describe('createHttpPatch', function () {
	it('decodes the credentials of a URL like Node.js', async function () {
		const server = http.createServer((req, res) => res.end(Buffer.from(req.headers.authorization!.replace(/^Basic /, ''), 'base64').toString()));
		await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
		try {
			const params = { getProxySupport: () => 'override', addCertificatesV1: () => false } as Partial<ProxyAgentParams> as ProxyAgentParams;
			const patched = createHttpPatch(params, http, (_flags, _req, _opts, _url, callback) => callback('DIRECT'));
			const url = `http://user%40example.com:p%40ss%3Aword@127.0.0.1:${(server.address() as net.AddressInfo).port}/`;
			const get = (request: (url: string, options: http.RequestOptions, callback: (res: http.IncomingMessage) => void) => http.ClientRequest) => new Promise<string>((resolve, reject) => {
				request(url, {}, res => {
					let body = '';
					res.on('data', chunk => body += chunk);
					res.on('end', () => resolve(body));
				}).on('error', reject);
			});

			assert.deepStrictEqual([await get(patched.get), await get(http.get)], ['user@example.com:p@ss:word', 'user@example.com:p@ss:word']);
		} finally {
			server.close();
		}
	});
});
