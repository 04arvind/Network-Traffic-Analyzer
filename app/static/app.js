const packetTable = document.getElementById('packet-table');
const alertsFeed = document.getElementById('alerts');
const totalPacketsEl = document.getElementById('total-packets');
const totalAlertsEl = document.getElementById('total-alerts');
const ppsEl = document.getElementById('packets-per-second');

const ppsChartCtx = document.getElementById('pps-chart');
const protocolChartCtx = document.getElementById('protocol-chart');

let ppsChart;
let protocolChart;

function formatTime(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour12: false });
}

function protocolColor(protocol) {
  switch (protocol) {
    case 'TCP': return '#5eead4';
    case 'UDP': return '#f59e0b';
    default: return '#94a3b8';
  }
}

function renderPacket(packet) {
  const row = document.createElement('tr');
  row.innerHTML = `
    <td>${formatTime(packet.timestamp)}</td>
    <td>${packet.src_ip ?? '-' }${packet.src_port ? ':' + packet.src_port : ''}</td>
    <td>${packet.dst_ip ?? '-' }${packet.dst_port ? ':' + packet.dst_port : ''}</td>
    <td><span class="badge" style="background:${protocolColor(packet.protocol)}22;color:${protocolColor(packet.protocol)}">${packet.protocol}</span></td>
    <td>${packet.tcp_flags ?? '-'}</td>
    <td>${packet.packet_size}</td>
  `;
  packetTable.prepend(row);
  while (packetTable.children.length > 60) {
    packetTable.lastElementChild?.remove();
  }
}

function renderAlert(alert) {
  const item = document.createElement('div');
  item.className = 'alert';
  item.innerHTML = `
    <div class="alert-head">
      <strong>${alert.rule.replaceAll('_', ' ')}</strong>
      <span class="badge ${alert.severity}">${alert.severity}</span>
    </div>
    <p>${alert.message}</p>
    <p class="muted">${formatTime(alert.timestamp)}${alert.source_ip ? ` • ${alert.source_ip}` : ''}${alert.destination_port ? ` • port ${alert.destination_port}` : ''}</p>
  `;
  alertsFeed.prepend(item);
  while (alertsFeed.children.length > 30) {
    alertsFeed.lastElementChild?.remove();
  }
}

function buildPpsSeries(packets) {
  const buckets = new Map();
  for (const packet of packets) {
    const key = new Date(packet.timestamp).toLocaleTimeString([], { hour12: false });
    buckets.set(key, (buckets.get(key) ?? 0) + 1);
  }
  return [...buckets.entries()].slice(-20);
}

function updateCharts(stats) {
  const series = buildPpsSeries(stats.recent_packets ?? []);
  const labels = series.map(([label]) => label);
  const values = series.map(([, value]) => value);
  packetBuckets = series;

  if (!ppsChart) {
    ppsChart = new Chart(ppsChartCtx, {
      type: 'line',
      data: {
        labels,
        datasets: [{
          label: 'Packets',
          data: values,
          borderColor: '#5eead4',
          backgroundColor: 'rgba(94, 234, 212, 0.15)',
          tension: 0.35,
          fill: true,
        }],
      },
      options: {
        responsive: true,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { color: 'rgba(148, 163, 184, 0.08)' }, ticks: { color: '#8ea2c0' } },
          y: { grid: { color: 'rgba(148, 163, 184, 0.08)' }, ticks: { color: '#8ea2c0' } },
        },
      },
    });
  } else {
    ppsChart.data.labels = labels;
    ppsChart.data.datasets[0].data = values;
    ppsChart.update('none');
  }

  const protocolLabels = (stats.protocol_breakdown ?? []).map((entry) => entry.protocol);
  const protocolValues = (stats.protocol_breakdown ?? []).map((entry) => entry.count);

  if (!protocolChart) {
    protocolChart = new Chart(protocolChartCtx, {
      type: 'doughnut',
      data: {
        labels: protocolLabels,
        datasets: [{
          data: protocolValues,
          backgroundColor: ['#5eead4', '#f59e0b', '#94a3b8', '#ef4444'],
        }],
      },
      options: {
        plugins: { legend: { position: 'bottom', labels: { color: '#d1d5db' } } },
      },
    });
  } else {
    protocolChart.data.labels = protocolLabels;
    protocolChart.data.datasets[0].data = protocolValues;
    protocolChart.update('none');
  }
}

function hydrate(stats) {
  totalPacketsEl.textContent = stats.total_packets ?? 0;
  totalAlertsEl.textContent = stats.total_alerts ?? 0;
  ppsEl.textContent = (stats.packets_per_second ?? 0).toFixed(2);
  packetTable.innerHTML = '';
  alertsFeed.innerHTML = '';
  (stats.recent_packets ?? []).slice().reverse().forEach(renderPacket);
  (stats.recent_alerts ?? []).slice().reverse().forEach(renderAlert);
  updateCharts(stats);
}

async function loadInitialState() {
  const response = await fetch('/stats');
  const stats = await response.json();
  hydrate(stats);
}

function connectLiveFeed() {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws';
  const socket = new WebSocket(`${scheme}://${location.host}/traffic/live`);

  socket.addEventListener('message', (event) => {
    const message = JSON.parse(event.data);
    if (message.type === 'snapshot') {
      hydrate(message.payload);
      return;
    }
    if (message.type === 'packet') {
      renderPacket(message.payload);
      totalPacketsEl.textContent = Number(totalPacketsEl.textContent || 0) + 1;
    }
    if (message.type === 'alert') {
      renderAlert(message.payload);
      totalAlertsEl.textContent = Number(totalAlertsEl.textContent || 0) + 1;
    }
  });

  socket.addEventListener('close', () => {
    document.getElementById('capture-state').textContent = 'Disconnected';
  });
}

loadInitialState().then(connectLiveFeed).catch((error) => {
  console.error(error);
  document.getElementById('capture-state').textContent = 'Offline';
});
