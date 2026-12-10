/* Configuration page of SOC Response Actions for Microsoft Defender.
 * Reads and saves [general] in approved_response.conf, keeps the approved_response_index macro equal to
 * the index setting, and marks the app as configured. All calls go through splunkd with the session of
 * the logged-in user (only admins can write). */
require([
    'jquery',
    'splunkjs/mvc',
    'splunkjs/mvc/simplexml/ready!'
], function ($, mvc) {
    'use strict';

    var APP = 'soc_response_defender';
    var FIELDS = ['index', 'identity_agent', 'wait_seconds', 'file_path_regex', 'investigation_regex'];
    var INDEX_OK = /^[a-z0-9][a-z0-9_-]{0,79}$/;
    var HOST_OK = /^[A-Za-z0-9-]{0,63}$/;

    var service = mvc.createService({ owner: 'nobody', app: APP });
    var $status = $('#ar-status');

    function show(msg, isError) {
        $status.text(msg).toggleClass('ar-error', !!isError);
    }

    function errText(err) {
        if (!err) { return ''; }
        if (err.data && err.data.messages && err.data.messages.length) { return err.data.messages[0].text; }
        return err.status ? ('HTTP ' + err.status) : String(err);
    }

    service.get('configs/conf-approved_response/general', { output_mode: 'json' }, function (err, resp) {
        if (err) { show('Error: ' + errText(err), true); return; }
        var content = resp.data.entry[0].content;
        FIELDS.forEach(function (f) { $('#ar-' + f).val(content[f] || ''); });
        show('Current settings loaded.');
    });

    function post(path, params) {
        return new Promise(function (resolve, reject) {
            service.post(path, params, function (err) { if (err) { reject(err); } else { resolve(); } });
        });
    }

    $('#ar-form').on('submit', function (ev) {
        ev.preventDefault();
        var values = {};
        FIELDS.forEach(function (f) { values[f] = String($('#ar-' + f).val() || '').trim(); });
        if (!INDEX_OK.test(values.index)) { show('Invalid index name (lowercase letters, digits, _ and -).', true); return; }
        if (!HOST_OK.test(values.identity_agent)) { show('Invalid host name (letters, digits and -, up to 63).', true); return; }
        var wait = parseInt(values.wait_seconds, 10);
        if (isNaN(wait) || wait < 0 || wait > 600) { show('Wait must be between 0 and 600 seconds.', true); return; }
        values.wait_seconds = String(wait);
        try { new RegExp(values.file_path_regex); new RegExp(values.investigation_regex); } catch (e) {
            show('Invalid regular expression: ' + e.message, true); return;
        }
        $('#ar-save').prop('disabled', true);
        post('configs/conf-approved_response/general', values)
            .then(function () { return post('configs/conf-macros/approved_response_index', { definition: 'index=' + values.index }); })
            .then(function () { return post('/services/apps/local/' + APP, { configured: 1 }); })
            .then(function () { show('Saved. New actions use the new settings.'); })
            .catch(function (err) { show('Error: ' + errText(err), true); })
            .then(function () { $('#ar-save').prop('disabled', false); });
    });
});
