/*
 * Native OPNsense Dashboard Widget for Rust DAED (os-daed)
 */

export default class Daed extends BaseTableWidget {
    constructor() {
        super();
        this.tickTimeout = 10;
    }

    getGridOptions() {
        return {
            sizeToContent: 450,
        };
    }

    getMarkup() {
        const $container = $('<div></div>');
        const $table = this.createTable('daedHealthTable', {
            headerPosition: 'left',
        });
        $container.append($table);
        return $container;
    }

    _esc(val) {
        return String(val ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    _statusBadge(data) {
        const st = String(data.status || 'unknown');
        const lvl = String(data.level || 'warn');
        let label = this.translations[st] || st;
        let cls = 'label-default';
        if (lvl === 'ok' || st === 'running') {
            cls = 'label-success';
            label = this.translations.running || 'Running';
        } else if (lvl === 'observe' || st === 'observe') {
            cls = 'label-info';
            label = this.translations.observe || 'Observe Only';
        } else if (lvl === 'warn') {
            cls = 'label-warning';
            if (st === 'standby') label = this.translations.standby || 'Standby';
        } else if (lvl === 'fail' || st === 'stopped') {
            cls = 'label-danger';
            label = st === 'stopped' ? (this.translations.stopped || 'Stopped') : (this.translations.degraded || 'Degraded');
        }
        const ver = data.version ? ` <span class="text-muted">v${this._esc(data.version)}</span>` : '';
        return `<span class="label ${cls}">${this._esc(label)}</span>${ver}`;
    }

    async onWidgetTick() {
        const data = await this.ajaxCall('/api/daed/service/health');
        if (!data || typeof data !== 'object' || !data.status) {
            this.displayError(this.translations.noData || 'Unable to fetch Rust DAED health status');
            return;
        }
        if (!this.dataChanged('daed-health', data)) {
            return;
        }

        const rss = (typeof data.rss_mib === 'number' && data.rss_mib > 0)
            ? `${data.rss_mib.toFixed(1)} MiB (PID ${this._esc(data.pid || '-')})`
            : '-';

        const scopeMap = {
            observe: this.translations.observe || 'Observe Only',
            include: 'Selected Hosts',
            lan: 'All LAN',
        };
        const scopeLabel = scopeMap[data.scope_mode] || String(data.scope_mode || '-');
        const scopeDetail = (data.excluded_count > 0)
            ? `${this._esc(scopeLabel)} (${Number(data.excluded_count)} excluded)`
            : this._esc(scopeLabel);

        const drops = Number(data.tun_drops || 0);
        const dropTag = drops > 0
            ? `<span class="text-danger">${drops} drops</span>`
            : `<span class="text-success">0 drops</span>`;
        const tunText = `${Number(data.tun_rx_packets || 0)} rx / ${Number(data.tun_tx_packets || 0)} tx · ${dropTag}`;

        const directText = `${Number(data.direct_entries || 0)} (${this._esc(data.direct_table || 'daed_direct')})`;
        const wdAlerts = Number(data.watchdog_alerts_24h || 0);
        const wdHtml = wdAlerts > 0
            ? `<span class="text-warning">${wdAlerts}</span>`
            : `<span class="text-success">0</span>`;

        const staleCount = Number(data.stale_wan_states || 0);
        const staleHtml = staleCount > 0
            ? `<span class="text-warning">${staleCount}</span>`
            : `<span class="text-success">0</span>`;

        const rows = [
            [`<div>${this._esc(this.translations.status || 'Status')}</div>`, `<div>${this._statusBadge(data)}</div>`],
            [`<div>${this._esc(this.translations.memory || 'Memory')}</div>`, `<div>${rss}</div>`],
            [`<div>${this._esc(this.translations.scope || 'Scope')}</div>`, `<div>${scopeDetail}</div>`],
            [`<div>${this._esc(this.translations.tunTraffic || 'TUN Traffic')}</div>`, `<div>${tunText}</div>`],
            [`<div>${this._esc(this.translations.directTable || 'Bypass Table')}</div>`, `<div>${directText}</div>`],
            [`<div>${this._esc(this.translations.watchdog || 'Watchdog Alerts (24h)')}</div>`, `<div>${wdHtml}</div>`],
            [`<div>${this._esc(this.translations.staleStates || 'Stale WAN States')}</div>`, `<div>${staleHtml}</div>`],
            [
                `<div>${this._esc(this.translations.console || 'Console')}</div>`,
                `<div><a href="/ui/daed">${this._esc(this.translations.openConsole || 'Open Rust DAED')}</a></div>`,
            ],
        ];
        super.updateTable('daedHealthTable', rows);
    }

    displayError(message) {
        $('#daedHealthTable').empty().append(
            $('<div class="error-message"></div>').text(String(message || ''))
        );
    }
}
