import type { Rewrite } from './types';

/** Editable config, intentionally separate from provider display metadata. */
export interface StaticRewrite {
	name: string;
	answer?: string | string[] | null;
	action?: 'answer' | 'upstream' | null;
	ttl?: number | null;
	answers?: Record<string, string | string[]> | null;
	views?: string[];
}

export interface RewritesDocument {
	hash: string;
	rewrites: StaticRewrite[];
}

export function displayRewrite(rule: StaticRewrite): Rewrite {
	return {
		name: rule.name,
		answer: rule.answer == null ? [] : typeof rule.answer === 'string' ? [rule.answer] : rule.answer,
		action: rule.action ?? 'answer',
		ttl: rule.ttl ?? null,
		source: 'config',
		views: rule.views ?? [],
		answers: rule.answers == null ? undefined : Object.fromEntries(Object.entries(rule.answers).map(([view, ips]) => [view, typeof ips === 'string' ? [ips] : ips]))
	};
}
