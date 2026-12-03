// Data payloads for the Svelte Flow node / edge components.
import type { TEdge, TNode } from './graph';
import type { Routed } from './layout';

export interface TopoNodeData extends Record<string, unknown> {
	n: TNode;
	w: number;
	h: number;
	sel: boolean;
	/** 'on' = on the trace / hovered neighbourhood, 'dim' = faded, undefined = normal. */
	state?: 'on' | 'dim';
	trace: boolean;
	decided: boolean;
	onselect: (id: string) => void;
}

export interface TopoEdgeData extends Record<string, unknown> {
	e: TEdge;
	r: Routed;
	state?: 'on' | 'dim';
	trace: boolean;
	label?: string;
}
