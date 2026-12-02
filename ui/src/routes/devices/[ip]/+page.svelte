<script lang="ts">
	// Per-device detail moved to /clients/[ip]; keep old links working.
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	$effect(() => {
		goto(`/clients/${encodeURIComponent(decodeURIComponent(page.params.ip ?? ''))}`, { replaceState: true });
	});
</script>
