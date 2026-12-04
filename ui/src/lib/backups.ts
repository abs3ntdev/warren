import { api, mockEnabled } from './api';

export const MAX_BACKUP_BYTES = 1024 * 1024;
export interface PortableBackup {
	format: 'warren-portable-config';
	version: 1;
	config: Record<string, unknown>;
	excluded: string[];
}
export interface BackupPreview {
	hash: string;
	candidate_hash: string;
	changes: { section: string; before: unknown; after: unknown }[];
	included: string[];
	excluded: string[];
	warnings: string[];
}

// Never let a demo UI export or restore the real server behind it.
async function post<T>(path: string, body?: unknown): Promise<T> {
	if (mockEnabled()) throw new Error('Backups are unavailable in demo mode. Turn off mock mode before accessing real server configuration.');
	return api.raw<T>('POST', `/backups/${path}`, { body });
}

export async function downloadBackup(): Promise<void> {
	const backup = await post<PortableBackup>('export');
	const blob = new Blob([JSON.stringify(backup, null, 2) + '\n'], { type: 'application/json' });
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = `warren-config-${new Date().toISOString().slice(0, 10)}.json`;
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function readBackup(file: File): Promise<PortableBackup> {
	if (file.size > MAX_BACKUP_BYTES) throw new Error('Backup exceeds the 1 MiB limit. Choose a smaller Warren configuration backup.');
	let value: unknown;
	try { value = JSON.parse(await file.text()); }
	catch { throw new Error('This file is not valid JSON. Choose an exported Warren configuration backup.'); }
	if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Backup must be a JSON object.');
	const object = value as Record<string, unknown>;
	if (object.format !== 'warren-portable-config' || object.version !== 1) throw new Error('Unsupported backup format or version. Choose a Warren portable configuration version 1 backup.');
	return value as PortableBackup;
}

export const previewBackup = (backup: PortableBackup) => post<BackupPreview>('preview', { backup });
export const restoreBackup = (backup: PortableBackup, hash: string, candidate_hash: string) =>
	post<{ restored: boolean; config_hash: string }>('restore', { backup, hash, candidate_hash, confirmed: true });
