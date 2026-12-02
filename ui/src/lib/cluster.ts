// Cluster role label for headers: "standalone" only when no peers are configured.

export interface ClusterStatus {
	vrrp_state: string | null;
	cluster?: { peers: { url: string; reachable: boolean | null; in_sync: boolean | null }[] };
}

export function clusterLabel(s: ClusterStatus): string {
	const n = s.cluster?.peers.length ?? 0;
	if (!n) return s.vrrp_state ? `VIP ${s.vrrp_state}` : 'standalone';
	const drift = s.cluster!.peers.filter((p) => p.reachable === false || p.in_sync === false).length;
	return `cluster (${n} peer${n === 1 ? '' : 's'}${drift ? `, ${drift} drift/down` : ''}) · ${s.vrrp_state ?? 'role unknown'}`;
}
