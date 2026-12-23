/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

import * as path from 'path';
import * as tls from 'tls';
import { Worker, WorkerOptions } from 'worker_threads';
import type { Log } from './index';

export const defaultSystemCertificatesWorkerTimeoutMs = 10_000;

export interface ReadNodeSystemCertificatesOptions {
	workerPath?: string;
	workerOptions?: WorkerOptions;
	timeoutMs?: number;
}

/**
 * Reading the system certificates can block for seconds on macOS (trust evaluation through `trustd`, microsoft/vscode#333830)
 * and intermittently on Windows (certificate stores, microsoft/vscode#352444). Elsewhere, Node.js reads them from OpenSSL's
 * default certificate file and directory.
 */
export function loadsNodeSystemCertificatesInWorker() {
	return process.platform === 'darwin' || process.platform === 'win32';
}

export async function readNodeSystemCertificates(log: Log, options?: ReadNodeSystemCertificatesOptions): Promise<string[]> {
	if (!loadsNodeSystemCertificatesInWorker()) {
		return tls.getCACertificates('system');
	}

	const workerPath = options?.workerPath ?? path.join(__dirname, 'systemCertificatesWorker.js');
	const timeoutMs = options?.timeoutMs ?? defaultSystemCertificatesWorkerTimeoutMs;

	try {
		return await new Promise<string[]>((resolve, reject) => {
			log.debug('ProxyResolver#loadSystemCertificates starting worker');
			const workerStart = Date.now();
			const worker = new Worker(workerPath, {
				name: 'System certificate loader',
				...options?.workerOptions,
			});
			worker.unref();

			let settled = false;
			const settle = (callback: () => void) => {
				if (settled) {
					return;
				}
				settled = true;
				clearTimeout(timer);
				callback();
			};

			const timer = setTimeout(() => {
				settle(() => {
					worker.terminate().catch(() => { });
					reject(new Error(`System certificate worker timed out after ${timeoutMs}ms`));
				});
			}, timeoutMs);
			timer.unref();

			worker.once('message', (certs: unknown) => {
				settle(() => {
					if (!isStringArray(certs)) {
						worker.terminate().catch(() => { });
						reject(new Error('System certificate worker returned an invalid result'));
						return;
					}
					resolve(certs);
				});
			});
			worker.on('error', err => settle(() => reject(err)));
			worker.once('exit', code => {
				log.debug(`ProxyResolver#loadSystemCertificates worker exited (${Date.now() - workerStart}ms)`, code);
				settle(() => reject(new Error(`System certificate worker exited with code ${code}`)));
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

function toErrorMessage(err: unknown): string {
	if (err instanceof Error) {
		return err.stack || err.message;
	}
	return String(err);
}
