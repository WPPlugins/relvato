/*
 * Relvato plugin: "Connect with Relvato" opens Relvato in a new tab (1.58.0), so the admin keeps this one. Loaded only
 * while the plugin isn't connected, on the screens that offer the link (see enqueue_connect_script). After a Connect
 * link was clicked, coming back to this tab asks this site — its own admin-ajax, with the nonce PHP gave — whether the
 * connection finished in the other tab, and if so opens the connected Dashboard. Nothing is sent anywhere else.
 */
(function () {
	var cfg = window.relvatoConnect;
	var links = document.querySelectorAll('a[data-rv-connect]');
	if (!cfg || !links.length || !window.fetch) return;
	var started = false;
	var asking = false;
	links.forEach(function (a) {
		a.addEventListener('click', function () { started = true; });
	});
	function ask() {
		if (!started || asking || document.visibilityState !== 'visible') return;
		asking = true;
		var body = new URLSearchParams();
		body.append('action', 'relvato_connect_status');
		body.append('_ajax_nonce', cfg.nonce);
		fetch(cfg.ajaxUrl, { method: 'POST', credentials: 'same-origin', body: body })
			.then(function (r) { return r.json(); })
			.then(function (j) {
				if (j && j.success && j.data && j.data.connected) window.location.href = cfg.done;
			})
			.catch(function () {})
			.then(function () { asking = false; });
	}
	document.addEventListener('visibilitychange', ask);
	window.addEventListener('focus', ask);
})();
