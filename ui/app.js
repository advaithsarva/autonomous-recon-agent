/* ZERO UI workbench -- autonomous recon agent.
   Every value is written with textContent / createElement. No innerHTML. */
(function () {
  'use strict';

  var THEME_KEY = 'zero-theme';
  var findings = [];
  var selected = -1;
  var busy = false;

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setText(id, text) {
    var node = $(id);
    if (node) node.textContent = String(text);
  }

  function tag(text, cls) {
    return el('span', 'tag ' + (cls || ''), text);
  }

  function emptyRow(tbody, cols, text) {
    var tr = el('tr');
    var td = el('td', 'empty', text);
    td.colSpan = cols;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function detailText(detail) {
    if (!detail) return '-';
    if (typeof detail === 'string') return detail;
    try {
      var text = JSON.stringify(detail);
      return text === '{}' ? '-' : text;
    } catch (e) {
      return '-';
    }
  }

  /* ---------- theme ---------- */

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem(THEME_KEY, theme); } catch (e) { /* private mode */ }
  }

  $('theme').addEventListener('click', function () {
    var current = document.documentElement.dataset.theme;
    applyTheme(current === 'dark' ? 'light' : 'dark');
  });

  /* ---------- transport ---------- */

  function readResponse(response) {
    return response.json().then(function (data) {
      if (!response.ok || !data.ok) {
        throw new Error(data.error || ('HTTP ' + response.status));
      }
      return data;
    });
  }

  function post(path, payload) {
    return fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload || {})
    }).then(readResponse);
  }

  function getJSON(path) {
    return fetch(path).then(readResponse);
  }

  /* ---------- input ---------- */

  function formPayload() {
    return {
      seed: Number($('seed').value),
      hosts: Number($('hosts').value),
      budget: Number($('budget').value),
      strategy: $('strategy').value,
      allow: $('allow').value,
      deny: $('deny').value,
      show_info: $('show-info').checked
    };
  }

  /* ---------- render: estate ---------- */

  function renderEstate(estate) {
    setText('stat-hosts', estate.hosts);
    setText('stat-services', estate.services.length);
    setText('stat-reachable', estate.reachable);
    setText('stat-firewalled', estate.firewalled.length);

    var tbody = $('oracle-body');
    clear(tbody);
    setText('oracle-count', estate.services.length + ' service(s)');
    if (!estate.services.length) {
      emptyRow(tbody, 5, 'This estate generated no services.');
      return;
    }
    estate.services.forEach(function (service) {
      var tr = el('tr');
      tr.appendChild(el('td', 'mono', service.host));
      tr.appendChild(el('td', 'num', service.port));
      tr.appendChild(el('td', 'mono', service.name));
      tr.appendChild(el('td', '', service.product));
      tr.appendChild(el('td', 'mono', service.version));
      tbody.appendChild(tr);
    });
  }

  /* ---------- render: engagement result ---------- */

  function severityClass(severity) {
    if (severity === 'critical' || severity === 'high') return 'bad';
    if (severity === 'medium') return 'vio';
    if (severity === 'low') return 'acc';
    return '';
  }

  function renderResult(result) {
    var summary = result.summary;
    var score = result.score;
    var input = result.input;

    setText('seed-chip', 'SEED ' + input.seed);
    setText('scope-chip', 'SCOPE ' + input.scope.allow.join(', ') +
      (input.scope.deny.length ? ' / DENY ' + input.scope.deny.join(', ') : ''));
    setText('stat-probes', summary.probes_spent + ' / ' + summary.probe_budget);
    setText('stat-recall', (score.recall * 100).toFixed(1) + '%');

    setText('chip-identified', 'identified: ' + score.identified + ' / ' + score.reachable);
    setText('chip-critical', 'critical: ' + score.critical);
    setText('chip-high', 'high: ' + score.high);
    setText('chip-risk', 'risk: ' + score.risk);

    renderSurface(result.attack_surface);
    renderFindings(result.findings);
    renderTranscript(result.transcript);
    renderRefusals(result.refusals);
    renderDecisions(result.decisions, summary, input);

    findings = result.findings;
    selected = -1;
    $('evidence-title').textContent = 'FINDING EVIDENCE';
    $('evidence-body').textContent = findings.length
      ? 'select a finding above' : 'no findings to show evidence for';
  }

  function renderSurface(surface) {
    var tbody = $('surface-body');
    clear(tbody);
    var addresses = Object.keys(surface).sort();
    setText('surface-count', addresses.length + ' host(s)');
    if (!addresses.length) {
      emptyRow(tbody, 6, 'No host answered. Try a larger budget or scope.');
      return;
    }
    addresses.forEach(function (address) {
      var host = surface[address];
      var tr = el('tr');
      tr.appendChild(el('td', 'mono', address));
      tr.appendChild(el('td', 'mono',
        host.open_ports.length ? host.open_ports.join(', ') : '-'));
      var services = Object.keys(host.services).map(function (port) {
        return port + ':' + host.services[port];
      });
      tr.appendChild(el('td', 'mono', services.length ? services.join(', ') : '-'));
      tr.appendChild(el('td', 'num', host.ports_tried));
      tr.appendChild(el('td', 'num', host.density.toFixed(3)));
      var filtered = el('td');
      filtered.appendChild(tag(host.filtered ? 'filtered' : 'no',
        host.filtered ? 'bad' : 'ok'));
      tr.appendChild(filtered);
      tbody.appendChild(tr);
    });
  }

  function renderFindings(list) {
    var tbody = $('findings-body');
    clear(tbody);
    setText('findings-count', list.length + ' finding(s)');
    if (!list.length) {
      emptyRow(tbody, 6, 'No findings. Run an engagement, or include info findings.');
      return;
    }
    list.forEach(function (finding, index) {
      var tr = el('tr');
      var sev = el('td');
      sev.appendChild(tag(finding.severity, severityClass(finding.severity)));
      tr.appendChild(sev);
      tr.appendChild(el('td', 'mono', finding.target));
      tr.appendChild(el('td', 'num', finding.port === null ? '-' : finding.port));
      tr.appendChild(el('td', '', finding.title));
      tr.appendChild(el('td', 'mono', finding.cve || '-'));
      var detail = el('td', '', finding.detail || '-');
      detail.title = finding.detail || '';
      tr.appendChild(detail);
      tr.addEventListener('click', function () {
        selectFinding(index);
      });
      tbody.appendChild(tr);
    });
  }

  function selectFinding(index) {
    var rows = $('findings-body').children;
    for (var i = 0; i < rows.length; i += 1) {
      rows[i].classList.toggle('sel', i === index);
    }
    selected = index;
    var finding = findings[index];
    if (!finding) return;
    var where = finding.port === null
      ? finding.target : finding.target + ':' + finding.port;
    $('evidence-title').textContent =
      finding.severity.toUpperCase() + ' / ' + where + ' / ' + finding.title;
    var lines = [];
    if (finding.detail) lines.push(finding.detail);
    lines.push('');
    (finding.evidence || []).forEach(function (observation) {
      var location = observation.port === undefined
        ? observation.target
        : observation.target + ':' + observation.port;
      lines.push(observation.tool + '(' + location + ') -> ' + observation.result);
      if (observation.detail) {
        lines.push('    ' + detailText(observation.detail));
      }
    });
    $('evidence-body').textContent = lines.join('\n');
  }

  function renderTranscript(transcript) {
    var tbody = $('transcript-body');
    clear(tbody);
    setText('transcript-count', transcript.length + ' probe(s)');
    if (!transcript.length) {
      emptyRow(tbody, 6, 'No probes were sent.');
      return;
    }
    transcript.forEach(function (observation, index) {
      var tr = el('tr');
      tr.appendChild(el('td', 'num', index + 1));
      tr.appendChild(el('td', 'mono', observation.tool));
      tr.appendChild(el('td', 'mono', observation.target));
      tr.appendChild(el('td', 'num',
        observation.port === undefined ? '-' : observation.port));
      tr.appendChild(el('td', 'mono', observation.result || '-'));
      tr.appendChild(el('td', 'mono', detailText(observation.detail)));
      tbody.appendChild(tr);
    });
  }

  function renderRefusals(refusals) {
    var tbody = $('refusals-body');
    clear(tbody);
    setText('refusals-count', refusals.length + ' refusal(s)');
    if (!refusals.length) {
      emptyRow(tbody, 3, 'No refusals: every target was inside scope.');
      return;
    }
    refusals.forEach(function (refusal) {
      var tr = el('tr');
      tr.appendChild(el('td', 'mono', refusal.tool));
      tr.appendChild(el('td', 'mono', refusal.target));
      tr.appendChild(el('td', '', refusal.reason));
      tbody.appendChild(tr);
    });
  }

  function renderDecisions(decisions, summary, input) {
    var box = $('decision-log');
    clear(box);
    setText('decision-count', decisions.length + ' note(s)');
    var head = [
      'strategy ' + input.strategy + '  seed ' + input.seed +
        '  hosts ' + input.hosts + '  budget ' + input.budget,
      'scope ' + detailText(input.scope),
      'probes ' + summary.probes_spent + ' of ' + summary.probe_budget +
        '  hosts with open ports ' + summary.hosts_with_open_ports +
        '  services identified ' + summary.services_identified,
      ''
    ];
    head.forEach(function (line) { box.appendChild(document.createTextNode(line + '\n')); });
    if (!decisions.length) {
      box.appendChild(document.createTextNode('(the strategy recorded no notes)\n'));
      return;
    }
    decisions.forEach(function (decision) {
      var line = '[' + String(decision.probes).padStart(4, ' ') + ' probes] ' +
        decision.note;
      box.appendChild(document.createTextNode(line + '\n'));
    });
    box.scrollTop = 0;
  }

  /* ---------- actions ---------- */

  function runEngagement() {
    if (busy) return;
    busy = true;
    var payload = formPayload();
    $('decision-log').textContent = 'running engagement...';
    post('/api/run', payload).then(function (data) {
      renderResult(data.result);
      return getJSON('/api/estate?seed=' + encodeURIComponent(payload.seed) +
        '&hosts=' + encodeURIComponent(payload.hosts));
    }).then(function (data) {
      renderEstate(data.estate);
    }).catch(function (error) {
      $('decision-log').textContent = '! ' + error.message;
    }).then(function () {
      busy = false;
    });
  }

  $('run-form').addEventListener('submit', function (event) {
    event.preventDefault();
    runEngagement();
  });

  $('run-top').addEventListener('click', function () {
    $('seed').value = '42';
    $('hosts').value = '24';
    $('budget').value = '250';
    $('strategy').value = 'agent';
    $('allow').value = '10.4.';
    $('deny').value = '';
    $('show-info').checked = false;
    runEngagement();
  });

  $('probe-form').addEventListener('submit', function (event) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    var payload = {
      seed: Number($('seed').value),
      hosts: Number($('hosts').value),
      target: $('probe-target').value,
      port: Number($('probe-port').value),
      tool: $('probe-tool').value,
      allow: $('probe-scope').value,
      deny: $('deny').value
    };
    post('/api/probe', payload).then(function (data) {
      var result = data.result;
      var lines = [];
      if (!result.allowed) {
        lines.push('REFUSED  ' + result.tool + '(' + result.target + ':' +
          result.port + ')');
        lines.push('  ' + result.reason);
        lines.push('  scope is default-deny; the gate raised OutOfScope');
      } else {
        var observation = result.observation;
        lines.push('ALLOWED  ' + observation.tool + '(' + observation.target +
          ':' + observation.port + ')');
        lines.push('  result   ' + observation.result);
        if (observation.detail) {
          lines.push('  detail   ' + detailText(observation.detail));
        }
        lines.push('  probes   ' + result.probes + ' spent, ' +
          result.remaining + ' left');
      }
      $('probe-result').textContent = lines.join('\n');
    }).catch(function (error) {
      $('probe-result').textContent = '! ' + error.message;
    }).then(function () {
      busy = false;
    });
  });

  /* ---------- boot ---------- */

  applyTheme(document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light');
  runEngagement();
}());
