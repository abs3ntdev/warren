import { api } from './api';
import type { ResolutionDiagnostics } from './diagnostics';

// Optional on older nodes. Never hold up the scoreboard or cache controls.
export class ResolutionSnapshot {
	data = $state.raw<ResolutionDiagnostics | null>();
	#pending = false;

	async refresh() {
		if (this.#pending) return;
		this.#pending = true;
		try { this.data = await api.resolutionDiagnostics(); }
		catch { this.data = null; }
		finally { this.#pending = false; }
	}
}
