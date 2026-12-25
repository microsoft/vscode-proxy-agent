/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Nathan Rajlich, Félicien François, Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

import * as net from 'net';
import * as http from 'http';
import type * as https from 'https';
import * as tls from 'tls';
import * as nodeurl from 'url';
import * as os from 'os';
import * as path from 'path';
import * as fs from 'fs';
import * as cp from 'child_process';
import * as crypto from 'crypto';
import * as undici from 'undici';
import * as stream from 'stream';
import { Worker } from 'worker_threads';

import { createPacProxyAgent, getProxyURLFromResolverResult, PacProxyAgent, ProxyResolveType } from './agent';
import type { IncomingHttpHeaders } from 'undici/types/header';

export enum LogLevel {
	Trace,
	Debug,
	Info,
	Warning,
	Error,
	Critical,
	Off
}

export type ProxyResolveEvent = {
	count: number;
	duration: number;
	errorCount: number;
	cacheCount: number;
	cacheSize: number;
	cacheRolls: number;
	envCount: number;
	settingsCount: number;
	localhostCount: number;
	envNoProxyCount: number;
	configNoProxyCount: number;
	results: ConnectionResult[];
};

interface ConnectionResult {
	proxy: string;
	connection: string;
	code: string;
	count: number;
}

const maxCacheEntries = 5000; // Cache can grow twice that much due to 'oldCache'.

export type LookupProxyAuthorization = (proxyURL: string, proxyAuthenticate: string | string[] | undefined, state: Record<string, any>) => Promise<string | undefined>;

export interface ProxyAuthorizationInfo {
	scheme: 'basic';
	host: string;
	port: number;
	realm: string;
	isProxy: true;
	attempt: number;
}

export interface ProxyAuthorizationCredentials {
	username: string;
	password: string;
}

export interface ProxyAuthorizationLookupParams {
	log: Log;
	lookupKerberosAuthorization?(proxyURL: string): Promise<string | undefined>;
	lookupAuthorization?(authInfo: ProxyAuthorizationInfo): Promise<ProxyAuthorizationCredentials | undefined>;
	onDidRequestAuthentication?(authenticationChallenges: string[]): void;
}

interface ProxyAuthorizationState {
	kerberosRequested?: boolean;
	basicAuthCacheUsed?: boolean;
	basicAuthAttempt?: number;
}

export interface Log {
	trace(message: string, ...args: any[]): void;
	debug(message: string, ...args: any[]): void;
	info(message: string, ...args: any[]): void;
	warn(message: string, ...args: any[]): void;
	error(message: string | Error, ...args: any[]): void;
}

export interface ProxyAgentParams {
	resolveProxy(url: string): Promise<string | undefined>;
	getProxyURL: () => string | undefined,
	getProxySupport: () => ProxySupportSetting,
	getNoProxyConfig?: () => string[],
	isAdditionalFetchSupportEnabled: () => boolean,
	isWebSocketPatchEnabled: () => boolean,
	addCertificatesV1: () => boolean,
	addCertificatesV2: () => boolean,
	loadSystemCertificatesFromNode: () => boolean | undefined;
	loadAdditionalCertificates(): Promise<string[]>;
	lookupProxyAuthorization?: LookupProxyAuthorization;
	log: Log;
	getLogLevel(): LogLevel;
	proxyResolveTelemetry(event: ProxyResolveEvent): void;
	isUseHostProxyEnabled: () => boolean;
	getNetworkInterfaceCheckInterval?: () => number;
	env: NodeJS.ProcessEnv;
}

export function createProxyAuthorizationLookup(params: ProxyAuthorizationLookupParams): LookupProxyAuthorization {
	const proxyAuthenticateCache: Record<string, string | string[] | undefined> = {};
	const basicAuthCache: Record<string, string | undefined> = {};

	return async (proxyURL, proxyAuthenticate, state: ProxyAuthorizationState): Promise<string | undefined> => {
		proxyURL = proxyURL.replace(/\/+$/, '');
		const cached = proxyAuthenticateCache[proxyURL];
		if (proxyAuthenticate) {
			proxyAuthenticateCache[proxyURL] = proxyAuthenticate;
		}
		params.log.trace('ProxyResolver#lookupProxyAuthorization callback', `proxyURL:${proxyURL}`, `proxyAuthenticate:${proxyAuthenticate}`, `proxyAuthenticateCache:${cached}`);
		const header = proxyAuthenticate || cached;
		const authenticate = Array.isArray(header) ? header : typeof header === 'string' ? [header] : [];
		params.onDidRequestAuthentication?.(authenticate);

		if (params.lookupKerberosAuthorization && authenticate.some(value => /^(Negotiate|Kerberos)( |$)/i.test(value)) && !state.kerberosRequested) {
			state.kerberosRequested = true;
			try {
				const authorization = await params.lookupKerberosAuthorization(proxyURL);
				if (authorization) {
					return authorization;
				}
			} catch (error) {
				params.log.debug('ProxyResolver#lookupProxyAuthorization Kerberos authentication failed', error);
			}
		}

		const basicAuthHeader = authenticate.find(value => /^Basic( |$)/i.test(value));
		if (params.lookupAuthorization && basicAuthHeader) {
			try {
				const cachedAuth = basicAuthCache[proxyURL];
				if (cachedAuth) {
					if (state.basicAuthCacheUsed) {
						params.log.debug('ProxyResolver#lookupProxyAuthorization Basic authentication deleting cached credentials', `proxyURL:${proxyURL}`);
						delete basicAuthCache[proxyURL];
					} else {
						params.log.debug('ProxyResolver#lookupProxyAuthorization Basic authentication using cached credentials', `proxyURL:${proxyURL}`);
						state.basicAuthCacheUsed = true;
						return cachedAuth;
					}
				}

				state.basicAuthAttempt = (state.basicAuthAttempt || 0) + 1;
				const realm = / realm="([^"]+)"/i.exec(basicAuthHeader)?.[1];
				params.log.debug('ProxyResolver#lookupProxyAuthorization Basic authentication lookup', `proxyURL:${proxyURL}`, `realm:${realm}`);
				const url = new URL(proxyURL);
				const credentials = await params.lookupAuthorization({
					scheme: 'basic',
					host: url.hostname,
					port: Number(url.port),
					realm: realm || '',
					isProxy: true,
					attempt: state.basicAuthAttempt,
				});
				if (credentials) {
					params.log.debug('ProxyResolver#lookupProxyAuthorization Basic authentication received credentials', `proxyURL:${proxyURL}`, `realm:${realm}`);
					const authorization = 'Basic ' + Buffer.from(`${credentials.username}:${credentials.password}`).toString('base64');
					basicAuthCache[proxyURL] = authorization;
					return authorization;
				}
				params.log.debug('ProxyResolver#lookupProxyAuthorization Basic authentication received no credentials', `proxyURL:${proxyURL}`, `realm:${realm}`);
			} catch (error) {
				params.log.error('ProxyResolver#lookupProxyAuthorization Basic authentication failed', error);
			}
		}
		return undefined;
	};
}

export type { ProxyResolveType } from './agent';

/**
 * Which configuration determined the resolved proxy. Mirrors the resolution
 * order in `useProxySettings`:
 * - `localhost`: the target is a loopback host (always direct).
 * - `noProxyConfig`: excluded by the `http.noProxy` setting.
 * - `noProxyEnv`: excluded by the `no_proxy`/`NO_PROXY` environment variable.
 * - `setting`: the `http.proxy` setting (via `getProxyURL`).
 * - `env`: the `http(s)_proxy` environment variable.
 * - `remote`: host proxy resolution is disabled (`isUseHostProxyEnabled` is false), e.g. in remote scenarios.
 * - `system_cached`: served from the in-memory cache of a previous system resolution.
 * - `system`: resolved via the operating system / PAC (`resolveProxy`).
 * - `fallback`: system resolution failed and a cached proxy was used as fallback.
 */
export type ProxyResolveSource = 'localhost' | 'noProxyConfig' | 'noProxyEnv' | 'setting' | 'env' | 'remote' | 'system_cached' | 'system' | 'fallback';

/**
 * Structured result of {@link createProxyResolver}'s `resolveProxyByURL`.
 */
export interface ResolvedProxyInfo {
	/** The resolved proxy URL, or `undefined` for a direct connection. */
	url: string | undefined;
	/** The resolved proxy type. */
	type: ProxyResolveType;
	/** Which configuration determined the result. */
	source: ProxyResolveSource;
	/**
	 * The full PAC-style result, such as `PROXY proxy1:8080; PROXY proxy2:8080; DIRECT`, of which `url` and `type`
	 * describe the first entry they recognize. Unlike `url`, it keeps the fallback entries. A proxy from the `http.proxy`
	 * setting or an environment variable appears as Electron's `session.resolveProxy` would return it: `PROXY`, `HTTPS`,
	 * `SOCKS5` or `SOCKS` (SOCKSv4) with `host:port`, without credentials or a path, and with the scheme's default port
	 * if it has none; a malformed one becomes `DIRECT`. `undefined` when the system resolver returned nothing.
	 */
	result: string | undefined;
}

/** The PAC entry types of {@link proxyFromConfigURL}, as Chromium formats them in PAC results. */
const configProxyTypes = new Map<string, { readonly scheme: string; readonly pacType: string; readonly defaultPort: number }>([
	['PROXY', { scheme: 'http', pacType: 'PROXY', defaultPort: 80 }],
	['HTTPS', { scheme: 'https', pacType: 'HTTPS', defaultPort: 443 }],
	['SOCKS', { scheme: 'socks', pacType: 'SOCKS5', defaultPort: 1080 }],
	['SOCKS4', { scheme: 'socks', pacType: 'SOCKS', defaultPort: 1080 }],
]);

/**
 * Formats the PAC entry of a proxy from the `http.proxy` setting or an environment variable, as {@link proxyFromConfigURL}
 * returns it, as Electron's `session.resolveProxy` formats its results.
 * E.g., "PROXY user:pass@Proxy:8080/" → "PROXY proxy:8080" and "SOCKS4 proxy" → "SOCKS proxy:1080"
 */
function toElectronProxyResult(configProxy: string): string {
	const [type, target] = configProxy.split(/\s+/, 2);
	const kind = configProxyTypes.get(type);
	if (!kind || !target) {
		return 'DIRECT';
	}
	try {
		// Only the host and port are used, so credentials, a path, a query and a fragment are dropped.
		const url = new URL(`${kind.scheme}://${target}`);
		return url.hostname ? `${kind.pacType} ${url.hostname.toLowerCase()}:${url.port || kind.defaultPort}` : 'DIRECT';
	} catch {
		return 'DIRECT';
	}
}

export function createProxyResolver(params: ProxyAgentParams) {
	const { getProxyURL, log, proxyResolveTelemetry: proxyResolverTelemetry, env } = params;
	if (loadsNodeSystemCertificatesInWorker() && params.loadSystemCertificatesFromNode() && (params.addCertificatesV1() || params.addCertificatesV2())) {
		void getOrLoadAdditionalCertificates(params)
			.catch(err => log.error('ProxyResolver#loadSystemCertificates preload error', toErrorMessage(err)));
	}
	let envProxy = proxyFromConfigURL(env.https_proxy || env.HTTPS_PROXY || env.http_proxy || env.HTTP_PROXY); // Not standardized.

	let envNoProxy = noProxyFromEnv(env.no_proxy || env.NO_PROXY); // Not standardized.

	let cacheRolls = 0;
	let oldCache = new Map<string, string>();
	let cache = new Map<string, string>();

	let lastNetworkInterfacesCheck = 0;
	let lastNetworkInterfacesSnapshot: string | undefined;

	function checkAndFlushCacheIfNetworkChanged() {
		const intervalMs = params.getNetworkInterfaceCheckInterval?.() ?? -1;
		if (intervalMs < 0) {
			return;
		}
		const now = Date.now();
		if (now - lastNetworkInterfacesCheck >= intervalMs) {
			lastNetworkInterfacesCheck = now;
			const currentSnapshot = JSON.stringify(os.networkInterfaces());
			if (lastNetworkInterfacesSnapshot) {
				if (lastNetworkInterfacesSnapshot !== currentSnapshot) {
					log.debug('ProxyResolver#getCachedProxy network interfaces changed, flushing cache');
					cache.clear();
					oldCache.clear();
				} else {
					log.debug('ProxyResolver#getCachedProxy network interfaces unchanged');
				}
			}
			lastNetworkInterfacesSnapshot = currentSnapshot;
		}
	}

	function getCacheKey(url: TargetURL) {
		// Expecting proxies to usually be the same per scheme://host:port. Assuming that for performance.
		return `${url.protocol}//${url.host}`;
	}
	function getCachedProxy(key: string) {
		checkAndFlushCacheIfNetworkChanged();
		let proxy = cache.get(key);
		if (proxy) {
			return proxy;
		}
		proxy = oldCache.get(key);
		if (proxy) {
			oldCache.delete(key);
			cacheProxy(key, proxy);
		}
		return proxy;
	}
	function cacheProxy(key: string, proxy: string) {
		cache.set(key, proxy);
		if (cache.size >= maxCacheEntries) {
			oldCache = cache;
			cache = new Map();
			cacheRolls++;
			log.debug('ProxyResolver#cacheProxy cacheRolls', cacheRolls);
		}
	}

	let timeout: NodeJS.Timer | undefined;
	let count = 0;
	let duration = 0;
	let errorCount = 0;
	let cacheCount = 0;
	let envCount = 0;
	let settingsCount = 0;
	let localhostCount = 0;
	let envNoProxyCount = 0;
	let configNoProxyCount = 0;
	let results: ConnectionResult[] = [];
	function logEvent() {
		timeout = undefined;
		proxyResolverTelemetry({ count, duration, errorCount, cacheCount, cacheSize: cache.size, cacheRolls, envCount, settingsCount, localhostCount, envNoProxyCount, configNoProxyCount, results });
		count = duration = errorCount = cacheCount = envCount = settingsCount = localhostCount = envNoProxyCount = configNoProxyCount = 0;
		results = [];
	}

	function resolveProxyWithRequest(flags: { useProxySettings: boolean, addCertificatesV1: boolean, testCertificates?: (string | Buffer)[] }, req: http.ClientRequest, opts: http.RequestOptions, url: string, callback: (proxy?: string, err?: unknown) => void) {
		if (!timeout) {
			timeout = setTimeout(logEvent, 10 * 60 * 1000);
		}

		const stackText = ''; // getLogLevel() === LogLevel.Trace ? '\n' + new Error('Error for stack trace').stack : '';

		addCertificatesToOptionsV1(params, flags.addCertificatesV1, opts, () => {
			if (!flags.useProxySettings) {
				callback('DIRECT');
				return;
			}
			try {
				useProxySettings(url, req, stackText, proxy => callback(proxy));
			} catch (err) {
				// Report through the callback, when certificates are loaded there is no caller left to throw to.
				log.error('ProxyResolver#resolveProxyWithRequest', toErrorMessage(err));
				callback(undefined, err);
			}
		}, flags.testCertificates);
	}

	function useProxySettings(url: string, req: http.ClientRequest | undefined, stackText: string, callback: (proxy: string | undefined, source: ProxyResolveSource) => void) {
		const parsedUrl = parseTargetURL(url);

		const hostname = parsedUrl.hostname.replace(/^\[(.*)\]$/, '$1'); // WHATWG URL keeps the brackets around IPv6 addresses.
		if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1' || hostname === '::ffff:7f00:1') {
			localhostCount++;
			callback('DIRECT', 'localhost');
			log.debug('ProxyResolver#resolveProxy localhost', url, 'DIRECT', stackText);
			return;
		}

		const secureEndpoint = parsedUrl.protocol === 'https:';
		const defaultPort = secureEndpoint ? 443 : 80;
		const port = String(parsedUrl.port || defaultPort);
		const bypassesProxy = (noProxy: (hostname: string, port: string) => boolean) =>
			noProxy(hostname, port) || (!!parsedUrl.originalHostname && noProxy(parsedUrl.originalHostname, port));

		// if there are any config entries present then env variables are ignored
		let noProxyConfig = params.getNoProxyConfig ? params.getNoProxyConfig() : [];
		if (noProxyConfig.length) {
			let configNoProxy = noProxyFromConfig(noProxyConfig); // Not standardized.
			if (typeof hostname === 'string' && bypassesProxy(configNoProxy)) {
				configNoProxyCount++;
				callback('DIRECT', 'noProxyConfig');
				log.debug('ProxyResolver#resolveProxy configNoProxy', url, 'DIRECT', stackText);
				return;
			}
		} else {
			if (typeof hostname === 'string' && bypassesProxy(envNoProxy)) {
				envNoProxyCount++;
				callback('DIRECT', 'noProxyEnv');
				log.debug('ProxyResolver#resolveProxy envNoProxy', url, 'DIRECT', stackText);
				return;
			}	
		}

		let settingsProxy = proxyFromConfigURL(getProxyURL());
		if (settingsProxy) {
			settingsCount++;
			callback(settingsProxy, 'setting');
			log.debug('ProxyResolver#resolveProxy settings', url, settingsProxy, stackText);
			return;
		}

		if (envProxy) {
			envCount++;
			callback(envProxy, 'env');
			log.debug('ProxyResolver#resolveProxy env', url, envProxy, stackText);
			return;
		}

		if (!params.isUseHostProxyEnabled()) {
			callback('DIRECT', 'remote');
			log.debug('ProxyResolver#resolveProxy unconfigured', url, 'DIRECT', stackText);
			return;
		}

		const key = getCacheKey(parsedUrl);
		const proxy = getCachedProxy(key);
		if (proxy) {
			cacheCount++;
			if (req) {
				collectResult(results, proxy, secureEndpoint ? 'HTTPS' : 'HTTP', req);
			}
			callback(proxy, 'system_cached');
			log.debug('ProxyResolver#resolveProxy cached', url, proxy, stackText);
			return;
		}

		const start = Date.now();
		params.resolveProxy(url) // Use full URL to ensure it is an actually used one.
			.then(proxy => {
				if (proxy) {
					cacheProxy(key, proxy);
					if (req) {
						collectResult(results, proxy, secureEndpoint ? 'HTTPS' : 'HTTP', req);
					}
				}
				callback(proxy, 'system');
				log.debug('ProxyResolver#resolveProxy', url, proxy, stackText);
			}).then(() => {
				count++;
				duration = Date.now() - start + duration;
			}, err => {
				errorCount++;
				const fallback: string | undefined = cache.values().next().value; // fall back to any proxy (https://github.com/microsoft/vscode/issues/122825)
				callback(fallback, 'fallback');
				log.error('ProxyResolver#resolveProxy', fallback, toErrorMessage(err), stackText);
			});
	}

	return {
		resolveProxyWithRequest,
		resolveProxyURL: (url: string) => new Promise<string | undefined>((resolve, reject) => {
			useProxySettings(url, undefined, '', result => {
				try {
					resolve(getProxyURLFromResolverResult(result).url);
				} catch (err) {
					reject(err);
				}
			});
		}),
		resolveProxyByURL: (url: string) => new Promise<ResolvedProxyInfo>((resolve, reject) => {
			useProxySettings(url, undefined, '', (result, source) => {
				try {
					const { url: proxyURL, type } = getProxyURLFromResolverResult(result);
					const configured = result && (source === 'setting' || source === 'env');
					resolve({ url: proxyURL, type, source, result: configured ? toElectronProxyResult(result) : result });
				} catch (err) {
					reject(err);
				}
			});
		}),
	};
}

interface TargetURL extends Pick<nodeurl.URL, 'protocol' | 'host' | 'hostname' | 'port'> {
	/** The IPv4 address as written if WHATWG URL normalized it, e.g., `192.168.001.001` for `192.168.1.1`. */
	originalHostname?: string;
}

const targetURLPattern = /^([a-z][a-z\d+.-]*:)\/\/(?:[^\\/?#]*@)?(\[[^\s\[\]\\/?#@]+\]|[^\s\[\]\\/?#@:]+)(?::(\d*))?(?=[/?#]|$)/i;

/**
 * Node accepts request hostnames that WHATWG URL rejects, such as `service.123` (taken for an invalid IPv4 address)
 * and `[fe80::1%eth0]` (IPv6 zone identifier). Falls back to extracting the parts needed for the proxy resolution.
 */
function parseTargetURL(url: string): TargetURL {
	const match = targetURLPattern.exec(url);
	try {
		const { protocol, host, hostname, port } = new nodeurl.URL(url);
		// No-proxy entries can be suffixes of the address as written, e.g., `168.001.001`.
		const originalHostname = match && net.isIPv4(hostname) ? match[2].toLowerCase() : undefined;
		return { protocol, host, hostname, port, originalHostname: originalHostname !== hostname ? originalHostname : undefined };
	} catch (err) {
		const hostname = match && toASCIIHostname(match[2]);
		if (!match || !hostname) {
			throw err;
		}
		const [, protocol, , port = ''] = match;
		return { protocol: protocol.toLowerCase(), host: port ? `${hostname}:${port}` : hostname, hostname, port };
	}
}

/**
 * Lowercases a hostname and converts internationalized labels to ASCII (Punycode) like `url.parse()` did, but without
 * WHATWG URL's IPv4 parsing of the last label. Keeps the case of an IPv6 zone identifier, which can be case-sensitive.
 */
function toASCIIHostname(hostname: string): string | undefined {
	if (hostname.startsWith('[')) {
		const zone = hostname.indexOf('%');
		return zone === -1 ? hostname.toLowerCase() : hostname.slice(0, zone).toLowerCase() + hostname.slice(zone);
	}
	const labels = hostname.toLowerCase().split('.');
	const asciiLabels = labels.map(label => /[^\x00-\x7f]/.test(label) ? nodeurl.domainToASCII(label) : label);
	return asciiLabels.some((label, i) => !label && labels[i]) ? undefined : asciiLabels.join('.'); // Empty if invalid.
}

function collectResult(results: ConnectionResult[], resolveProxy: string, connection: string, req: http.ClientRequest) {
	const proxy = resolveProxy ? String(resolveProxy).trim().split(/\s+/, 1)[0] : 'EMPTY';
	req.on('response', res => {
		const code = `HTTP_${res.statusCode}`;
		const result = findOrCreateResult(results, proxy, connection, code);
		result.count++;
	});
	req.on('error', err => {
		const code = err && typeof (<any>err).code === 'string' && (<any>err).code || 'UNKNOWN_ERROR';
		const result = findOrCreateResult(results, proxy, connection, code);
		result.count++;
	});
}

function findOrCreateResult(results: ConnectionResult[], proxy: string, connection: string, code: string): ConnectionResult {
	for (const result of results) {
		if (result.proxy === proxy && result.connection === connection && result.code === code) {
			return result;
		}
	}
	const result = { proxy, connection, code, count: 0 };
	results.push(result);
	return result;
}

function proxyFromConfigURL(configURL: string | undefined) {
	if (!configURL) {
		return undefined;
	}
	const url = (configURL || '').trim();
	const i = url.indexOf('://');
	if (i === -1) {
		return undefined;
	}
	const scheme = url.substr(0, i).toLowerCase();
	const proxy = url.substr(i + 3);
	if (scheme === 'http') {
		return 'PROXY ' + proxy;
	} else if (scheme === 'https') {
		return 'HTTPS ' + proxy;
	} else if (scheme === 'socks' || scheme === 'socks5' || scheme === 'socks5h') {
		return 'SOCKS ' + proxy;
	} else if (scheme === 'socks4' || scheme === 'socks4a') {
		return 'SOCKS4 ' + proxy;
	}
	return undefined;
}

/**
 * Returns the IPv4 address in the form WHATWG URL gives request hostnames, or `undefined` if the name is not an IPv4
 * address. E.g., "192.168.001.001" → "192.168.1.1"
 */
function toCanonicalIPv4(name: string): string | undefined {
	if (!/^[\da-fx.]+$/i.test(name)) {
		return undefined; // E.g., a CIDR range (`192.168.1.1/24`) or a URL with a path, which would parse as the address alone.
	}
	try {
		const { hostname } = new nodeurl.URL(`http://${name}/`);
		return net.isIPv4(hostname) ? hostname : undefined;
	} catch {
		return undefined;
	}
}

function shouldBypassProxy(value: string[]) {
	if (value.includes("*")) {
		return () => true;
	}
	const filters = value
		.map(s => s.trim().split(':', 2))
		.map(([name, port]) => ({ name, port }))
		.filter(filter => !!filter.name)
		.flatMap(({ name, port }) => {
			const domain = name[0] === '.' ? name : `.${name}`;
			// In addition to the name as written, because that can also be a suffix (e.g., `123` for `service.123`).
			const ipv4 = toCanonicalIPv4(name);
			return ipv4 && ipv4 !== name ? [{ domain, port }, { domain: `.${ipv4}`, port }] : [{ domain, port }];
		});
	if (!filters.length) {
		return () => false;
	}
	return (hostname: string, port: string) => filters.some(({ domain, port: filterPort }) => {
		return `.${hostname.toLowerCase()}`.endsWith(domain) && (!filterPort || isSamePort(port, filterPort));
	});
}

/** Compares numerically, because WHATWG URL drops leading zeros (e.g., `08443` → `8443`) while the filter keeps them. */
function isSamePort(port: string, filterPort: string) {
	return port === filterPort || /^\d+$/.test(port) && /^\d+$/.test(filterPort) && Number(port) === Number(filterPort);
}

function noProxyFromEnv(envValue?: string) {
	const value = (envValue || '')
		.trim()
		.toLowerCase()
		.split(',');
	return shouldBypassProxy(value);
}

function noProxyFromConfig(noProxy: string[]) {
	const value = noProxy
		.map((item) => item.trim().toLowerCase());
	return shouldBypassProxy(value);
}

export type ProxySupportSetting = 'override' | 'fallback' | 'on' | 'off';

export type ResolveProxyWithRequest = (flags: { useProxySettings: boolean, addCertificatesV1: boolean, testCertificates?: (string | Buffer)[] }, req: http.ClientRequest, opts: http.RequestOptions, url: string, callback: (proxy?: string, err?: unknown) => void) => void;

export function createHttpPatch(params: ProxyAgentParams, originals: typeof http | typeof https, resolveProxy: ResolveProxyWithRequest) {
	return {
		get: patch(originals.get),
		request: patch(originals.request)
	};

	function patch(original: typeof http.get) {
		function patched(url?: string | nodeurl.URL | null, options?: http.RequestOptions | null, callback?: (res: http.IncomingMessage) => void): http.ClientRequest {
			if (typeof url !== 'string' && !(url && (<any>url).searchParams)) {
				callback = <any>options;
				options = url;
				url = null;
			}
			if (typeof options === 'function') {
				callback = options;
				options = null;
			}
			options = options || {};

			if (options.socketPath) {
				return original.apply(null, arguments as any);
			}

			const originalAgent = options.agent;
			if (originalAgent === true) {
				throw new Error('Unexpected agent option: true');
			}
			const isHttps = (originals.globalAgent as any).protocol === 'https:';
			const optionsPatched = originalAgent instanceof PacProxyAgent;
			const config = params.getProxySupport();
			const useProxySettings = !optionsPatched && (config === 'override' || config === 'fallback' || (config === 'on' && originalAgent === undefined));
			// If Agent.options.ca is set to undefined, it overwrites RequestOptions.ca.
			const originalOptionsCa = isHttps ? (options as https.RequestOptions).ca : undefined;
			const originalAgentCa = isHttps && originalAgent instanceof originals.Agent && (originalAgent as https.Agent).options && 'ca' in (originalAgent as https.Agent).options && (originalAgent as https.Agent).options.ca;
			const originalCa = originalAgentCa !== false ? originalAgentCa : originalOptionsCa;
			const addCertificatesV1 = !optionsPatched && params.addCertificatesV1() && isHttps && !originalCa;

			if (useProxySettings || addCertificatesV1) {
				if (url) {
					const parsed = typeof url === 'string' ? new nodeurl.URL(url) : url;
					const urlOptions = {
						protocol: parsed.protocol,
						hostname: parsed.hostname.lastIndexOf('[', 0) === 0 ? parsed.hostname.slice(1, -1) : parsed.hostname,
						port: parsed.port,
						path: `${parsed.pathname}${parsed.search}`
					};
					if (parsed.username || parsed.password) {
						options.auth = `${parsed.username}:${parsed.password}`;
					}
					options = { ...urlOptions, ...options };
				} else {
					options = { ...options };
				}
				const resolveP = (req: http.ClientRequest, opts: http.RequestOptions, url: string): Promise<string | undefined> => new Promise<string | undefined>((resolve, reject) => resolveProxy({ useProxySettings, addCertificatesV1, testCertificates: (options as SecureContextOptionsPatch).testCertificates }, req, opts, url, (proxy, err) => err ? reject(err) : resolve(proxy)));
				const host = options.hostname || options.host;
				const isLocalhost = !host || host === 'localhost' || host === '127.0.0.1'; // Avoiding https://github.com/microsoft/vscode/issues/120354
				const agent = createPacProxyAgent(resolveP, {
					originalAgent: (!useProxySettings || isLocalhost || config === 'fallback') ? originalAgent : undefined,
					lookupProxyAuthorization: params.lookupProxyAuthorization,
					// keepAlive: ((originalAgent || originals.globalAgent) as { keepAlive?: boolean }).keepAlive, // Skipping due to https://github.com/microsoft/vscode/issues/228872.
					_vscodeTestReplaceCaCerts: (options as SecureContextOptionsPatch)._vscodeTestReplaceCaCerts,
				}, opts => new Promise<void>(resolve => addCertificatesToOptionsV1(params, params.addCertificatesV1(), opts, resolve, (options as SecureContextOptionsPatch).testCertificates)));
				agent.protocol = isHttps ? 'https:' : 'http:';
				options.agent = agent
				if (isHttps) {
					(options as https.RequestOptions).ca = originalCa;
				}
				return original(options, callback);
			}

			return original.apply(null, arguments as any);
		}
		return patched;
	}
}

export interface SecureContextOptionsPatch {
	_vscodeAdditionalCaCerts?: (string | Buffer)[];
	_vscodeTestReplaceCaCerts?: boolean;
	testCertificates?: (string | Buffer)[];
}

export interface CreateFetchPatchOptions {
	interceptors?: readonly undici.Dispatcher.DispatcherComposeInterceptor[];
}

export function createNetPatch(params: ProxyAgentParams, originals: typeof net) {
	return {
		connect: patchNetConnect(params, originals.connect),
	};
}

function patchNetConnect(params: ProxyAgentParams, original: typeof net.connect): typeof net.connect {
    function connect(options: net.NetConnectOpts, connectionListener?: () => void): net.Socket;
    function connect(port: number, host?: string, connectionListener?: () => void): net.Socket;
    function connect(path: string, connectionListener?: () => void): net.Socket;
	function connect(...args: any[]): net.Socket {
		if (params.getLogLevel() === LogLevel.Trace) {
			params.log.trace('ProxyResolver#net.connect', toLogString(args));
		}
		if (!params.addCertificatesV2()) {
			return original.apply(null, arguments as any);
		}
		const socket = new net.Socket();
		(socket as any).connecting = true;
		getOrLoadAdditionalCertificates(params)
			.then(() => {
				const options: net.NetConnectOpts | undefined = args.find(arg => arg && typeof arg === 'object');
				if (options?.timeout) {
					socket.setTimeout(options.timeout);
				}
				socket.connect.apply(socket, arguments as any);
			})
			.catch(err => {
				params.log.error('ProxyResolver#net.connect', toErrorMessage(err));
			});
		return socket;
	}
	return connect;
}

export function createTlsPatch(params: ProxyAgentParams, originals: typeof tls) {
	return {
		connect: patchTlsConnect(params, originals.connect),
		createSecureContext: patchCreateSecureContext(originals.createSecureContext),
	};
}

function patchTlsConnect(params: ProxyAgentParams, original: typeof tls.connect): typeof tls.connect {
	function connect(options: tls.ConnectionOptions, secureConnectListener?: () => void): tls.TLSSocket;
	function connect(port: number, host?: string, options?: tls.ConnectionOptions, secureConnectListener?: () => void): tls.TLSSocket;
	function connect(port: number, options?: tls.ConnectionOptions, secureConnectListener?: () => void): tls.TLSSocket;
	function connect(...args: any[]): tls.TLSSocket {
		if (params.getLogLevel() === LogLevel.Trace) {
			params.log.trace('ProxyResolver#tls.connect', toLogString(args));
		}
		let options: tls.ConnectionOptions | undefined = args.find(arg => arg && typeof arg === 'object');
		if (!params.addCertificatesV2() || options?.ca) {
			return original.apply(null, arguments as any);
		}
		const testCerts = (options as SecureContextOptionsPatch | undefined)?.testCertificates;
		let secureConnectListener: (() => void) | undefined = args.find(arg => typeof arg === 'function');
		if (!options) {
			options = {};
			const listenerIndex = args.findIndex(arg => typeof arg === 'function');
			if (listenerIndex !== -1) {
				args[listenerIndex - 1] = options;
			} else {
				args[2] = options;
			}
		} else {
			options = {
				...options
			};
		}
		const port = typeof args[0] === 'number' ? args[0]
			: typeof args[0] === 'string' && !isNaN(Number(args[0])) ? Number(args[0]) // E.g., http2 module passes port as string.
			: options.port;
		const host = typeof args[1] === 'string' ? args[1] : options.host;
		let tlsSocket: tls.TLSSocket;
		if (options.socket) {
			if (!options.secureContext) {
				options.secureContext = tls.createSecureContext(options);
			}
			const certificates = _certs.get(!!params.loadSystemCertificatesFromNode())?.result;
			if (!certificates) {
				params.log.trace('ProxyResolver#tls.connect waiting for existing socket connect');
				options.socket.once('connect' , () => {
					params.log.trace('ProxyResolver#tls.connect got existing socket connect - adding certs');
					for (const cert of _certs.get(!!params.loadSystemCertificatesFromNode())?.result || []) {
						options!.secureContext!.context.addCACert(cert);
					}
					if (testCerts) {
						for (const cert of testCerts) {
							options!.secureContext!.context.addCACert(cert);
						}
					}
				});
			} else {
				params.log.trace('ProxyResolver#tls.connect existing socket already connected - adding certs');
				for (const cert of certificates) {
					options!.secureContext!.context.addCACert(cert);
				}
				if (testCerts) {
					for (const cert of testCerts) {
						options!.secureContext!.context.addCACert(cert);
					}
				}
			}
		} else {
			if (!options.secureContext) {
				options.secureContext = tls.createSecureContext(options);
			}
			params.log.trace('ProxyResolver#tls.connect creating unconnected socket');
			const socket = options.socket = new net.Socket();
			(socket as any).connecting = true;
			getOrLoadAdditionalCertificates(params)
				.then(caCertificates => {
					params.log.trace('ProxyResolver#tls.connect adding certs before connecting socket');
					for (const cert of caCertificates) {
						options!.secureContext!.context.addCACert(cert);
					}
					if (testCerts) {
						for (const cert of testCerts) {
							options!.secureContext!.context.addCACert(cert);
						}
					}
					if (options?.timeout) {
						socket.setTimeout(options.timeout);
						socket.once('timeout', () => {
							tlsSocket.emit('timeout');
						});
					}
					socket.connect({
						port: port!,
						host,
						...options,
					});
				})
				.catch(err => {
					params.log.error('ProxyResolver#tls.connect', toErrorMessage(err));
				});
		}
		if (typeof args[1] === 'string') {
			tlsSocket = original(port!, host!, options, secureConnectListener);
		} else if (typeof args[0] === 'number' || typeof args[0] === 'string' && !isNaN(Number(args[0]))) {
			tlsSocket = original(port!, options, secureConnectListener);
		} else {
			tlsSocket = original(options, secureConnectListener);
		}
		return tlsSocket;
	}
	return connect;
}

function patchCreateSecureContext(original: typeof tls.createSecureContext): typeof tls.createSecureContext {
	return function (details?: tls.SecureContextOptions): ReturnType<typeof tls.createSecureContext> {
		const context = original.apply(null, arguments as any);
		const certs = (details as SecureContextOptionsPatch)?._vscodeAdditionalCaCerts;
		if (certs) {
			for (const cert of certs) {
				context.context.addCACert(cert);
			}
		}
		return context;
	};
}

export function createFetchPatch(params: ProxyAgentParams, originalFetch: typeof globalThis.fetch, resolveProxyURL: (url: string) => Promise<string | undefined>, options?: CreateFetchPatchOptions) {
	const interceptors = options?.interceptors;
	const hasInterceptors = !!interceptors && interceptors.length > 0;
	// Caches the composed dispatcher per base agent so all requests share the
	// same composed dispatcher.
	const composedAgentCache = hasInterceptors ? new WeakMap<undici.Dispatcher, undici.Dispatcher>() : undefined;
	function withInterceptors(agent: undici.Dispatcher | undefined): undici.Dispatcher | undefined {
		if (!agent || !composedAgentCache) {
			return agent;
		}
		let composed = composedAgentCache.get(agent);
		if (!composed) {
			composed = agent.compose(...interceptors!);
			composedAgentCache.set(agent, composed);
		}
		return composed;
	}
	return async function patchedFetch(input: string | URL | Request, init?: RequestInit) {
		if (!params.isAdditionalFetchSupportEnabled()) {
			return originalFetch(input, init);
		}
		const agentOptions = getAgentOptions(init);
		if (agentOptions.socketPath) {
			return originalFetch(input, init);
		}
		const proxySupport = params.getProxySupport();
		const doResolveProxy = proxySupport === 'override' || proxySupport === 'fallback' || (proxySupport === 'on' && ((init as any)?.dispatcher) === undefined);
		const addCerts = params.addCertificatesV1() || params.addCertificatesV2(); // There is no v2 for `fetch`, checking both settings.
		if (!doResolveProxy && !addCerts) {
			return originalFetch(input, init);
		}
		const urlString = typeof input === 'string' ? input : 'cache' in input ? input.url : input.toString();
		const proxyURL = doResolveProxy ? await resolveProxyURL(urlString) : undefined;
		if (!proxyURL && !addCerts) {
			return originalFetch(input, init);
		}
		const systemCA = addCerts ? [...tls.rootCertificates, ...await getOrLoadAdditionalCertificates(params)] : undefined;
		const { allowH2 } = agentOptions;
		const requestCA = agentOptions.requestCA || systemCA;
		const proxyCA = agentOptions.proxyCA || systemCA;
		if (!proxyURL) {
			const modifiedInit = {
				...init,
				dispatcher: withInterceptors(getAgent(agentOptions.dispatcher, allowH2, requestCA, addCerts)),
			};
			return originalFetch(input, modifiedInit);
		}

		const modifiedInit = {
			...init,
			dispatcher: withInterceptors(getProxyAgent(params, agentOptions.dispatcher, proxyURL, allowH2, requestCA, proxyCA, addCerts)),
		};
		return originalFetch(input, modifiedInit);
	};
}

let previousAddCertsAgent: boolean | undefined = undefined;
let defaultAgent: undici.Agent | undefined = undefined;
let agentCache = new WeakMap<undici.Dispatcher, undici.Agent>();
function getAgent(originalDispatcher: undici.Dispatcher | undefined, allowH2: boolean | undefined, requestCA: string | Buffer | (string | Buffer)[] | undefined, currentAddCerts: boolean): undici.Agent | undefined {
	if (previousAddCertsAgent !== currentAddCerts) {
		previousAddCertsAgent = currentAddCerts;
		defaultAgent = undefined;
		agentCache = new WeakMap<undici.Dispatcher, undici.Agent>();
	}
	if (!originalDispatcher) {
		if (!defaultAgent) {
			defaultAgent = createAgent(allowH2, requestCA);
		}
		return defaultAgent;
	}

	if (!agentCache.has(originalDispatcher)) {
		agentCache.set(originalDispatcher, createAgent(allowH2, requestCA));
	}
	return agentCache.get(originalDispatcher);
}

function createAgent(allowH2: boolean | undefined, requestCA: string | Buffer | (string | Buffer)[] | undefined) {
	return new undici.Agent({
		allowH2,
		connect: { ca: requestCA },
	});
}

let previousAddCertsProxyAgent: boolean | undefined = undefined;
let previousLookupProxyAuthorization: LookupProxyAuthorization | undefined = undefined;
let defaultProxyAgents = new Map<string, undici.ProxyAgent>();
let proxyAgentCache = new WeakMap<undici.Dispatcher, Map<string, undici.ProxyAgent>>();
function getProxyAgent(
	params: ProxyAgentParams,
	originalDispatcher: undici.Dispatcher | undefined,
	proxyURL: string,
	allowH2: boolean | undefined,
	requestCA: string | Buffer | (string | Buffer)[] | undefined,
	proxyCA: string | Buffer | (string | Buffer)[] | undefined,
	currentAddCerts: boolean,
): undici.ProxyAgent {
	const shouldClearCache = previousAddCertsProxyAgent !== currentAddCerts || previousLookupProxyAuthorization !== params.lookupProxyAuthorization;
	if (shouldClearCache) {
		previousAddCertsProxyAgent = currentAddCerts;
		previousLookupProxyAuthorization = params.lookupProxyAuthorization;
		defaultProxyAgents = new Map<string, undici.ProxyAgent>();
		proxyAgentCache = new WeakMap<undici.Dispatcher, Map<string, undici.ProxyAgent>>();
	}

	if (!originalDispatcher) {
		if (!defaultProxyAgents.has(proxyURL)) {
			defaultProxyAgents.set(proxyURL, createProxyAgent(params, proxyURL, allowH2, requestCA, proxyCA));
		}
		return defaultProxyAgents.get(proxyURL)!;
	}

	let dispatcherCache = proxyAgentCache.get(originalDispatcher);
	if (!dispatcherCache) {
		dispatcherCache = new Map<string, undici.ProxyAgent>();
		proxyAgentCache.set(originalDispatcher, dispatcherCache);
	}

	if (!dispatcherCache.has(proxyURL)) {
		dispatcherCache.set(proxyURL, createProxyAgent(params, proxyURL, allowH2, requestCA, proxyCA));
	}
	return dispatcherCache.get(proxyURL)!;
}

function createProxyAgent(
	params: ProxyAgentParams,
	proxyURL: string,
	allowH2: boolean | undefined,
	requestCA: string | Buffer | (string | Buffer)[] | undefined,
	proxyCA: string | Buffer | (string | Buffer)[] | undefined,
): undici.ProxyAgent {
	return new undici.ProxyAgent({
		uri: proxyURL,
		allowH2,
		requestTls: requestCA ? { allowH2, ca: requestCA } : { allowH2 },
		// Supplying proxyTls also enables TLS to SOCKS proxies in undici.
		proxyTls: new URL(proxyURL).protocol === 'https:' ? { allowH2, ca: proxyCA } : undefined,
		clientFactory: (origin: URL, opts: object): undici.Dispatcher => (new undici.Pool(origin, opts) as any).compose((dispatch: undici.Dispatcher['dispatch']) => {
			class ProxyAuthHandler extends undici.DecoratorHandler {
				private connectResponseHeaders?: IncomingHttpHeaders;
				private connectResponseStatusCode?: number;
				constructor(private dispatch: undici.Dispatcher['dispatch'], private options: undici.Dispatcher.DispatchOptions, private handler: undici.Dispatcher.DispatchHandler, private state: Record<string, any>) {
					super(handler);
				}
				private forwardResponseError(controller: undici.Dispatcher.DispatchController, err: Error): void {
					if (this.connectResponseHeaders) {
						(err as any).connectResponseHeaders = this.connectResponseHeaders;
					}
					if (this.connectResponseStatusCode !== undefined) {
						(err as any).connectResponseStatusCode = this.connectResponseStatusCode;
					}
					this.handler.onResponseError?.(controller, err);
				}
				onResponseError(controller: undici.Dispatcher.DispatchController, err: Error): void {
					if (!(err instanceof ProxyAuthError)) {
						return this.forwardResponseError(controller, err);
					}
					(async () => {
						try {
							const proxyAuthorization = await params.lookupProxyAuthorization?.(proxyURL!, err.proxyAuthenticate, this.state);
							if (proxyAuthorization) {
								setProxyAuthorizationHeader(this.options, proxyAuthorization);
								this.dispatch(this.options, this);
							} else {
								this.forwardResponseError(controller, new undici.errors.RequestAbortedError(`Proxy response (407) ?.== 200 when HTTP Tunneling`)); // Mimick undici's behavior
							}
						} catch (err: any) {
							this.forwardResponseError(controller, err);
						}
					})();
				}
				onRequestUpgrade?(controller: undici.Dispatcher.DispatchController, statusCode: number, headers: IncomingHttpHeaders, socket: stream.Duplex): void {
					this.connectResponseHeaders = headers;
					this.connectResponseStatusCode = statusCode;
					if (statusCode === 407 && headers) {
						let proxyAuthenticate: string | string[] | undefined;
						for (const header in headers) {
							if (header.toLowerCase() === 'proxy-authenticate') {
								proxyAuthenticate = headers[header];
								break;
							}
						}
						if (proxyAuthenticate) {
							controller.abort(new ProxyAuthError(proxyAuthenticate));
							return;
						}
					}
					this.handler.onRequestUpgrade?.(controller, statusCode, headers, socket);
				}
			}
			return function proxyAuthDispatch(options: undici.Dispatcher.DispatchOptions, handler: undici.Dispatcher.DispatchHandler) {
				const state: Record<string, any> = {};
				(async () => {
					try {
						const proxyAuthorization = await params.lookupProxyAuthorization?.(proxyURL, undefined, state);
						if (proxyAuthorization) {
							setProxyAuthorizationHeader(options, proxyAuthorization);
						}
					} catch (err) {
						// 407 handler will retry with auth.
						params.log.error('ProxyResolver#proxyAuthDispatch lookupProxyAuthorization failed', toErrorMessage(err));
					}
					dispatch(options, new ProxyAuthHandler(dispatch, options, handler, state));
				})();
			};
		}),
	});
}

export function createWebSocketPatch(params: ProxyAgentParams, originalWebSocket: typeof globalThis.WebSocket, resolveProxyURL: (url: string) => Promise<string | undefined>) {
	const PatchedWebSocket = function WebSocket(url: string | URL, protocols?: string | string[] | { protocols?: string | string[]; dispatcher?: undici.Dispatcher; headers?: HeadersInit }) {
		if (!params.isWebSocketPatchEnabled()) {
			return new originalWebSocket(url, protocols as any);
		}
		const proxySupport = params.getProxySupport();
		const addCerts = params.addCertificatesV1() || params.addCertificatesV2();
		let init: { protocols?: string | string[]; dispatcher?: undici.Dispatcher; headers?: HeadersInit };
		if (protocols === undefined || protocols === null) {
			init = {};
		} else if (typeof protocols === 'string' || Array.isArray(protocols)) {
			init = { protocols };
		} else {
			init = { ...protocols };
		}
		const hasCallerDispatcher = init.dispatcher !== undefined;
		const doResolveProxy = proxySupport === 'override' || proxySupport === 'fallback' || (proxySupport === 'on' && !hasCallerDispatcher);
		if (!doResolveProxy && !addCerts) {
			return new originalWebSocket(url, protocols as any);
		}

		const proxyDispatcher = new ProxyDispatcher(params, resolveProxyURL, doResolveProxy, addCerts, init.dispatcher);
		init.dispatcher = proxyDispatcher;
		const ws = new originalWebSocket(url, init as any);
		Object.defineProperty(ws, 'responseHeaders', {
			get() { return proxyDispatcher.responseHeaders; },
			enumerable: true,
			configurable: true,
		});
		Object.defineProperty(ws, 'responseStatusCode', {
			get() { return proxyDispatcher.responseStatusCode; },
			enumerable: true,
			configurable: true,
		});
		Object.defineProperty(ws, 'responseStatusText', {
			get() { return proxyDispatcher.responseStatusText; },
			enumerable: true,
			configurable: true,
		});
		Object.defineProperty(ws, 'networkError', {
			get() { return proxyDispatcher.networkError; },
			enumerable: true,
			configurable: true,
		});
		return ws;
	} as unknown as typeof globalThis.WebSocket;

	PatchedWebSocket.prototype = originalWebSocket.prototype;
	Object.defineProperties(PatchedWebSocket, {
		CONNECTING: { value: originalWebSocket.CONNECTING, enumerable: true },
		OPEN: { value: originalWebSocket.OPEN, enumerable: true },
		CLOSING: { value: originalWebSocket.CLOSING, enumerable: true },
		CLOSED: { value: originalWebSocket.CLOSED, enumerable: true },
	});

	return PatchedWebSocket;
}

class ProxyDispatcher extends undici.Dispatcher {
	responseHeaders?: Record<string, string | string[] | undefined>;
	responseStatusCode?: number;
	responseStatusText?: string;
	networkError?: Error;

	constructor(
		private params: ProxyAgentParams,
		private resolveProxyURL: (url: string) => Promise<string | undefined>,
		private doResolveProxy: boolean,
		private addCerts: boolean,
		private originalDispatcher: undici.Dispatcher | undefined,
	) {
		super();
	}

	dispatch(opts: undici.Dispatcher.DispatchOptions, handler: undici.Dispatcher.DispatchHandler): boolean {
		const self = this;
		function captureError(err: Error): void {
			const connectHeaders = (err as any).connectResponseHeaders as IncomingHttpHeaders | undefined;
			if (connectHeaders) {
				self.responseHeaders = convertHeaders(connectHeaders);
			}
			if ((err as any).connectResponseStatusCode !== undefined) {
				self.responseStatusCode = (err as any).connectResponseStatusCode;
			}
			if (!self.networkError) {
				self.networkError = err;
			}
		}
		const wrappedHandler: undici.Dispatcher.DispatchHandler = {
			...handler,
			// Current API.
			onResponseStart(controller: undici.Dispatcher.DispatchController, statusCode: number, headers: IncomingHttpHeaders, statusMessage?: string): void {
				self.responseStatusCode = statusCode;
				self.responseStatusText = statusMessage;
				self.responseHeaders = convertHeaders(headers);
				return handler.onResponseStart?.(controller, statusCode, headers, statusMessage);
			},
			onResponseError(controller: undici.Dispatcher.DispatchController, err: Error): void {
				captureError(err);
				return handler.onResponseError?.(controller, err);
			},
			onRequestUpgrade(controller: undici.Dispatcher.DispatchController, statusCode: number, headers: IncomingHttpHeaders, socket: stream.Duplex): void {
				self.responseStatusCode = statusCode;
				self.responseHeaders = convertHeaders(headers);
				return handler.onRequestUpgrade?.(controller, statusCode, headers, socket);
			},
			// Deprecated API still used by undici's internal core.
			onHeaders(statusCode: number, rawHeaders: Buffer[], resume: () => void, statusText: string): boolean {
				self.responseStatusCode = statusCode;
				self.responseStatusText = statusText;
				self.responseHeaders = parseRawHeaders(rawHeaders);
				return (handler as any).onHeaders?.(statusCode, rawHeaders, resume, statusText) ?? true;
			},
			onError(err: Error): void {
				captureError(err);
				return (handler as any).onError?.(err);
			},
			onUpgrade(statusCode: number, rawHeaders: Buffer[] | string[] | null, socket: stream.Duplex): void {
				self.responseStatusCode = statusCode;
				if (rawHeaders) {
					self.responseHeaders = parseRawHeaders(rawHeaders);
				}
				return (handler as any).onUpgrade?.(statusCode, rawHeaders, socket);
			},
		};
		const url = opts.origin?.toString();
		(async () => {
			try {
				// Map ws:/wss: to http:/https: for proxy resolution
				let resolveURL = url;
				if (resolveURL) {
					resolveURL = resolveURL.replace(/^ws(s?):/, 'http$1:');
				}
				const proxyURL = this.doResolveProxy && resolveURL ? await this.resolveProxyURL(resolveURL) : undefined;
				const systemCA = this.addCerts ? [...tls.rootCertificates, ...await getOrLoadAdditionalCertificates(this.params)] : undefined;
				const callerOptions = getAgentOptions({ dispatcher: this.originalDispatcher } as any);
				const requestCA = callerOptions.requestCA || systemCA;
				const proxyCA = callerOptions.proxyCA || systemCA;
				let dispatcher: undici.Dispatcher;
				if (proxyURL) {
					dispatcher = getProxyAgent(this.params, this.originalDispatcher, proxyURL, callerOptions.allowH2, requestCA, proxyCA, this.addCerts);
				} else if (this.addCerts) {
					dispatcher = getAgent(this.originalDispatcher, callerOptions.allowH2, requestCA, this.addCerts)!;
				} else if (this.originalDispatcher) {
					dispatcher = this.originalDispatcher;
				} else {
					dispatcher = undici.getGlobalDispatcher();
				}
				dispatcher.dispatch(opts, wrappedHandler);
			} catch (err: any) {
				handler.onResponseError?.(null as any, err);
			}
		})();
		return true;
	}

	close(): Promise<void> {
		return Promise.resolve();
	}

	destroy(): Promise<void> {
		return Promise.resolve();
	}
}

function parseRawHeaders(rawHeaders: Buffer[] | string[]): Record<string, string | string[] | undefined> {
	const headers: Record<string, string | string[] | undefined> = {};
	for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
		const key = rawHeaders[i].toString().toLowerCase();
		const value = rawHeaders[i + 1].toString();
		const existing = headers[key];
		if (existing === undefined) {
			headers[key] = value;
		} else if (Array.isArray(existing)) {
			existing.push(value);
		} else {
			headers[key] = [existing, value];
		}
	}
	return headers;
}

function convertHeaders(headers: IncomingHttpHeaders): Record<string, string | string[] | undefined> {
	const result: Record<string, string | string[] | undefined> = {};
	for (const key in headers) {
		result[key.toLowerCase()] = headers[key];
	}
	return result;
}

/** @internal Exported for testing */
export function setProxyAuthorizationHeader(options: undici.Dispatcher.DispatchOptions, proxyAuthorization: string): void {
	const headers = options.headers;
	if (!headers) {
		options.headers = ['Proxy-Authorization', proxyAuthorization];
	} else if (Array.isArray(headers) && (headers.length === 0 || Array.isArray(headers[0]))) {
		// Tuple array format: [['Header1', 'value1'], ['Header2', 'value2'], ...]
		const tuplesArray = headers as unknown as [string, string | string[] | undefined][];
		const i = tuplesArray.findIndex(([key]) => key.toLowerCase() === 'proxy-authorization');
		if (i === -1) {
			tuplesArray.push(['Proxy-Authorization', proxyAuthorization]);
		} else {
			tuplesArray[i][1] = proxyAuthorization;
		}
	} else if (Array.isArray(headers)) {
		// Flat array format: ['Header1', 'value1', 'Header2', 'value2', ...]
		const i = headers.findIndex((value, index) => index % 2 === 0 && typeof value === 'string' && value.toLowerCase() === 'proxy-authorization');
		if (i === -1) {
			headers.push('Proxy-Authorization', proxyAuthorization);
		} else {
			headers[i + 1] = proxyAuthorization;
		}
	} else if (Symbol.iterator in headers) {
		// Iterable of tuples format (e.g., Map): [['Header1', 'value1'], ['Header2', 'value2'], ...]
		const headersArray = [...headers as Iterable<[string, string | string[] | undefined]>];
		const i = headersArray.findIndex(([key]) => key.toLowerCase() === 'proxy-authorization');
		if (i === -1) {
			headersArray.push(['Proxy-Authorization', proxyAuthorization]);
		} else {
			headersArray[i][1] = proxyAuthorization;
		}
		options.headers = headersArray;
	} else {
		// Record format: { 'Header1': 'value1', 'Header2': 'value2', ... }
		headers['Proxy-Authorization'] = proxyAuthorization;
	}
}

class ProxyAuthError extends Error {
	constructor(public proxyAuthenticate: string | string[]) {
		super('Proxy authentication required');
	}
}

const agentOptions = Symbol('agentOptions');
const proxyAgentOptions = Symbol('proxyAgentOptions');

export function patchUndici(originalUndici: typeof undici) {
	const originalAgent = originalUndici.Agent;
	const patchedAgent = function PatchedAgent(opts?: undici.Agent.Options): undici.Agent {
		const agent = new originalAgent(opts);
		(agent as any)[agentOptions] = {
			...opts,
			...(opts?.connect && typeof opts?.connect === 'object' ? { connect: { ...opts.connect } } : undefined),
		};
		return agent;
	};
	patchedAgent.prototype = originalAgent.prototype;
	(originalUndici as any).Agent = patchedAgent;

	const originalProxyAgent = originalUndici.ProxyAgent;
	const patchedProxyAgent = function PatchedProxyAgent(opts: undici.ProxyAgent.Options | string): undici.ProxyAgent {
		const proxyAgent = new originalProxyAgent(opts);
		(proxyAgent as any)[proxyAgentOptions] = typeof opts === 'string' ? opts : {
			...opts,
			...(opts?.connect && typeof opts?.connect === 'object' ? { connect: { ...opts.connect } } : undefined),
		};
		return proxyAgent;
	};
	patchedProxyAgent.prototype = originalProxyAgent.prototype;
	(originalUndici as any).ProxyAgent = patchedProxyAgent;
}

function getAgentOptions(requestInit: RequestInit | undefined) {
	let allowH2: boolean | undefined;
	let requestCA: string | Buffer | Array<string | Buffer> | undefined;
	let proxyCA: string | Buffer | Array<string | Buffer> | undefined;
	let socketPath: string | undefined;
	const dispatcher: undici.Dispatcher = (requestInit as any)?.dispatcher;
	let originalAgentOptions: undici.Agent.Options | undefined = dispatcher && (dispatcher as any)[agentOptions];
	if (dispatcher && !originalAgentOptions) {
		// Handles bundled extension code where undici does not get patched.
		const optionsSymbol = Object.getOwnPropertySymbols(dispatcher).find(s => s.description === 'options');
		if (optionsSymbol) {
			originalAgentOptions = (dispatcher as any)[optionsSymbol];
		}
	}
	if (originalAgentOptions && typeof originalAgentOptions === 'object') {
		allowH2 = originalAgentOptions.allowH2;
		if (originalAgentOptions.connect && typeof originalAgentOptions.connect === 'object') {
			requestCA = 'ca' in originalAgentOptions.connect && originalAgentOptions.connect.ca || undefined;
			socketPath = originalAgentOptions.connect.socketPath || undefined;
		}
	}
	let originalProxyAgentOptions: undici.ProxyAgent.Options | string | undefined = dispatcher && (dispatcher as any)[proxyAgentOptions];
	if (dispatcher && !originalProxyAgentOptions) {
		// Handles bundled extension code where undici does not get patched.
		const proxyAgentSymbol = Object.getOwnPropertySymbols(dispatcher).find(s => s.description === 'proxy agent');
		if (proxyAgentSymbol) {
			const proxyAgent = (dispatcher as any)[proxyAgentSymbol];
			if (proxyAgent && typeof proxyAgent === 'object') {
				const optionsSymbol = Object.getOwnPropertySymbols(proxyAgent).find(s => s.description === 'options');
				if (optionsSymbol) {
					originalProxyAgentOptions = (proxyAgent as any)[optionsSymbol];
				}
			}
		}
	}
	if (originalProxyAgentOptions && typeof originalProxyAgentOptions === 'object') {
		allowH2 = originalProxyAgentOptions.allowH2;
		requestCA = originalProxyAgentOptions.requestTls && 'ca' in originalProxyAgentOptions.requestTls && originalProxyAgentOptions.requestTls.ca || undefined;
		proxyCA = originalProxyAgentOptions.proxyTls && 'ca' in originalProxyAgentOptions.proxyTls && originalProxyAgentOptions.proxyTls.ca || undefined;
	}
	return { dispatcher, allowH2, requestCA, proxyCA, socketPath };
}

function addCertificatesToOptionsV1(params: ProxyAgentParams, addCertificatesV1: boolean, opts: http.RequestOptions | tls.ConnectionOptions, callback: () => void, testCertificates?: (string | Buffer)[]) {
	if (addCertificatesV1) {
		getOrLoadAdditionalCertificates(params)
			.then(caCertificates => {
				const allCerts: (string | Buffer)[] = testCertificates?.length ? [...caCertificates, ...testCertificates] : caCertificates;
				if ((opts as SecureContextOptionsPatch)._vscodeTestReplaceCaCerts) {
					(opts as https.RequestOptions).ca = allCerts;
				} else {
					(opts as SecureContextOptionsPatch)._vscodeAdditionalCaCerts = allCerts;
				}
				callback();
			})
			.catch(err => {
				params.log.error('ProxyResolver#addCertificatesV1', toErrorMessage(err));
			});
	} else {
		callback();
	}
}

const _certs = new Map<boolean, { promise: Promise<string[]>; result: string[] | undefined }>();
export async function getOrLoadAdditionalCertificates(params: ProxyAgentParams) {
	const loadFromNode = !!params.loadSystemCertificatesFromNode();
	if (!_certs.has(loadFromNode)) {
		const cert: { promise: Promise<string[]>; result: string[] | undefined } = {
			promise: (async () => {
				const result = await params.loadAdditionalCertificates();
				return cert!.result = result; // need to await before accessing cert.
			})(),
			result: undefined
		};
		_certs.set(loadFromNode, cert);
		void cert.promise.catch(() => {
			if (_certs.get(loadFromNode) === cert) {
				_certs.delete(loadFromNode);
			}
		});
	}
	return _certs.get(loadFromNode)!.promise;
}

export interface CertificateParams {
	loadSystemCertificatesFromNode: () => boolean | undefined;
	log: Log;
}

function filterExpiredCertificates(params: CertificateParams, certs: string[]) {
	const now = Date.now();
	const filtered = certs
		.filter(cert => {
			try {
				const parsedCert = new crypto.X509Certificate(cert);
				const parsedDate = Date.parse(parsedCert.validTo);
				return isNaN(parsedDate) || parsedDate > now;
			} catch (err) {
				params.log.debug('ProxyResolver#filterExpiredCertificates parse error', toErrorMessage(err));
				return false;
			}
		});
	params.log.debug('ProxyResolver#filterExpiredCertificates count filtered', filtered.length);
	return filtered;
}

const _systemCertificatesPromises = new Map<boolean, Promise<string[]>>();
export function loadSystemCertificates(params: CertificateParams) {
	const loadFromNode = !!params.loadSystemCertificatesFromNode?.(); // Checking if function exists for backward compatibility.
	let systemCertificatesPromise = _systemCertificatesPromises.get(loadFromNode);
	if (!systemCertificatesPromise) {
		if (loadFromNode) {
			systemCertificatesPromise = (async () => {
				const start = Date.now();
				const certs = await readNodeSystemCertificates(params.log);
				params.log.debug(`ProxyResolver#loadSystemCertificates from Node.js count (${Date.now() - start}ms)`, certs.length);
				return filterExpiredCertificates(params, certs);
			})();
		} else {
			systemCertificatesPromise = (async () => {
				try {
					const start = Date.now();
					const certs = await readSystemCertificates();
					params.log.debug(`ProxyResolver#loadSystemCertificates count (${Date.now() - start}ms)`, certs.length);
					return filterExpiredCertificates(params, certs);
				} catch (err) {
					params.log.error('ProxyResolver#loadSystemCertificates error', toErrorMessage(err));
					return [];
				}
			})();
		}
		_systemCertificatesPromises.set(loadFromNode, systemCertificatesPromise);
		void systemCertificatesPromise.catch(() => {
			if (_systemCertificatesPromises.get(loadFromNode) === systemCertificatesPromise) {
				_systemCertificatesPromises.delete(loadFromNode);
			}
		});
	}
	return systemCertificatesPromise;
}

export function resetCaches() {
	_certs.clear();
	_systemCertificatesPromises.clear();
}

/**
 * Reading the system certificates can block for seconds on macOS (trust evaluation through `trustd`, microsoft/vscode#333830)
 * and intermittently on Windows (certificate stores, microsoft/vscode#352444). Elsewhere, Node.js reads them from OpenSSL's
 * default certificate file and directory.
 */
function loadsNodeSystemCertificatesInWorker() {
	return process.platform === 'darwin' || process.platform === 'win32';
}

async function readNodeSystemCertificates(log: Log): Promise<string[]> {
	if (!loadsNodeSystemCertificatesInWorker()) {
		return tls.getCACertificates('system');
	}

	try {
		return await new Promise<string[]>((resolve, reject) => {
			log.debug('ProxyResolver#loadSystemCertificates starting worker');
			const workerStart = Date.now();
			const worker = new Worker(path.join(__dirname, 'systemCertificatesWorker.js'), { name: 'System certificate loader' });
			worker.unref();
			let settled = false;
			worker.once('message', (certs: unknown) => {
				settled = true;
				if (!isStringArray(certs)) {
					void worker.terminate();
					reject(new Error('System certificate worker returned an invalid result'));
					return;
				}
				resolve(certs);
			});
			worker.once('error', err => {
				settled = true;
				reject(err);
			});
			worker.once('exit', code => {
				log.debug(`ProxyResolver#loadSystemCertificates worker exited (${Date.now() - workerStart}ms)`, code);
				if (!settled) {
					reject(new Error(`System certificate worker exited with code ${code}`));
				}
			});
		});
	} catch (err) {
		log.warn('ProxyResolver#loadSystemCertificates worker failed, falling back to main thread', toErrorMessage(err));
		return tls.getCACertificates('system');
	}
}

function isStringArray(value: unknown): value is string[] {
	return Array.isArray(value) && value.every(item => typeof item === 'string');
}

async function readSystemCertificates(): Promise<string[]> {
	if (process.platform === 'win32') {
		return readWindowsCaCertificates();
	}
	if (process.platform === 'darwin') {
		return readMacCaCertificates();
	}
	if (process.platform === 'linux') {
		return readLinuxCaCertificates();
	}
	return [];
}

async function readWindowsCaCertificates() {
	// @ts-ignore Windows only
	const winCA = await import('@vscode/windows-ca-certs');

	let ders: any[] = [];
	const store = new winCA.Crypt32();
	try {
		let der: any;
		while (der = store.next()) {
			ders.push(der);
		}
	} finally {
		store.done();
	}

	const certs = new Set(ders.map(derToPem));
	return Array.from(certs);
}

async function readMacCaCertificates() {
	const stdout = await new Promise<string>((resolve, reject) => {
		const child = cp.spawn('/usr/bin/security', ['find-certificate', '-a', '-p']);
		const stdout: string[] = [];
		child.stdout.setEncoding('utf8');
		child.stdout.on('data', str => stdout.push(str));
		child.on('error', reject);
		child.on('exit', code => code ? reject(code) : resolve(stdout.join('')));
	});
	const certs = new Set(stdout.split(/(?=-----BEGIN CERTIFICATE-----)/g)
		.filter(pem => !!pem.length));
	return Array.from(certs);
}

const linuxCaCertificatePaths = [
	'/etc/ssl/certs/ca-certificates.crt', // Debian / Ubuntu / Alpine / Fedora
	'/etc/ssl/certs/ca-bundle.crt', // Fedora
	'/etc/ssl/ca-bundle.pem', // OpenSUSE
	'/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem', // Fedora 43+
];

async function readLinuxCaCertificates() {
	for (const certPath of linuxCaCertificatePaths) {
		try {
			const content = await fs.promises.readFile(certPath, { encoding: 'utf8' });
			const certs = new Set(content.split(/(?=-----BEGIN CERTIFICATE-----)/g)
				.filter(pem => !!pem.length));
			return Array.from(certs);
		} catch (err: any) {
			if (err?.code !== 'ENOENT') {
				throw err;
			}
		}
	}
	return [];
}

function derToPem(blob: Buffer) {
	const lines = ['-----BEGIN CERTIFICATE-----'];
	const der = blob.toString('base64');
	for (let i = 0; i < der.length; i += 64) {
		lines.push(der.substr(i, 64));
	}
	lines.push('-----END CERTIFICATE-----', '');
	return lines.join(os.EOL);
}

function toErrorMessage(err: any) {
	return err && (err.stack || err.message) || String(err);
}

export function toLogString(args: any[]) {
	return `[${args.map(arg => JSON.stringify(arg, (key, value) => {
			const t = typeof value;
			if (t === 'object') {
				if (key) {
					if ((key === 'ca' || key === '_vscodeAdditionalCaCerts' || key === 'testCertificates') && Array.isArray(value)) {
						return `[${value.length} certs]`;
					}
					if (key === 'ca' && (typeof value === 'string' || Buffer.isBuffer(value))) {
						return `[${(value.toString().match(/-----BEGIN CERTIFICATE-----/g) || []).length} certs]`;
					}
					return !value || value.toString ? String(value) : Object.prototype.toString.call(value);
				} else {
					return value;
				}
			}
			if (t === 'function') {
				return `[Function: ${value.name}]`;
			}
			if (t === 'bigint') {
				return String(value);
			}
			if (t === 'string' && value.length > 25) {
				const len = `[${value.length} chars]`;
				return `${value.substr(0, 25 - len.length)}${len}`;
			}
			return value;
		})).join(', ')}]`;
}
