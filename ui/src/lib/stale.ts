// Unused rule cleanup: wire types + API calls. Server: src/api/stale.rs (hits from the query log).

import { api } from './api';

export type RuleKind = 'rewrite' | 'allow' | 'block' | 'schedule_block' | 'forwarder';
export type StaleStatus = 'active' | 'stale' | 'never_matched_within_retention';

export interface RuleRef {
	kind: RuleKind;
	name: string;
	group?: string;
	schedule?: string;
}

export interface StaleRule extends RuleRef {
	source: string;
	file: string | null;
	hits: number;
	hits_in_window: number;
	last_hit_ms: number | null;
	status: StaleStatus;
	approximate: boolean;
	detail: string;
}

export interface StaleResp {
	days: number;
	querylog_plugin: string;
	retention_days: number;
	history_start_ms: number | null;
	history_shorter_than_window: boolean;
	checked: number;
	rules: StaleRule[];
	hash: string | null;
}

export interface StaleRemoved {
	removed: (RuleRef & { file: string })[];
	config_hash: string;
}

export const staleApi = {
	list: (days: number, all = false) => api.raw<StaleResp>('GET', '/rules/stale', { query: { days, all: all || undefined } }),
	remove: (rules: RuleRef[], hash?: string | null) => api.raw<StaleRemoved>('POST', '/rules/stale/remove', { body: hash ? { rules, hash } : { rules } })
};

export const ruleKey = (r: RuleRef) => [r.kind, r.group ?? '', r.schedule ?? '', r.name].join('|');
export const ref = ({ kind, name, group, schedule }: RuleRef): RuleRef => ({ kind, name, ...(group ? { group } : {}), ...(schedule ? { schedule } : {}) });

export const kindLabel: Record<RuleKind, string> = { rewrite: 'rewrite', allow: 'allow', block: 'block', schedule_block: 'schedule block', forwarder: 'forwarder' };
