'use strict';

/**
 * An agent whose hooks cannot ask the user (or whose "ask" the agent does not enforce) must not get a silent "no
 * opinion" for a call zn wanted to confirm: that would let the call run. zn blocks it instead, with the reason and
 * the way to approve it. Used by the Codex, Cursor (preToolUse, MCP and read hooks), OpenCode and Gemini adapters.
 */
function askAsDeny(agentName, d) {
  // modelMessage: a reason that is safe for the model to read when the alert is only for the person (a canary hit).
  const why = (d && (d.modelMessage || d.message)) || 'zn needs your confirmation for this action.';
  return why + ' ' + agentName + ' cannot show that question, so zn blocked the action instead. ' +
    'Next step: tell the user exactly what was blocked and why. If the user approves it, they can run it themselves outside the agent, ' +
    'or ask you to try again after they have changed what zn objected to; do not retry the same action on your own.';
}

/**
 * The decision is a question that this agent cannot show. Not counted: a rewrite proposal (updatedInput), and a
 * "soft" ask, which only shows the user a reason while the action stays safe without the answer (a command already
 * wrapped in `zn run`, whose approval the vault asks for itself, or a write that keeps its markers). A real question
 * merged into a rewrite proposal or a soft ask carries confirm: true and is always a plain ask.
 */
function isPlainAsk(d) {
  return Boolean(d) && d.decision === 'ask' && (d.confirm === true || (!d.updatedInput && !d.soft));
}

/** What only the person should read when the model's reason is a generic line (d.modelMessage), else undefined. */
function askUserAlert(d) {
  return d && d.modelMessage && typeof d.userAlert === 'string' && d.userAlert ? d.userAlert : undefined;
}

/**
 * On a deny, what only the person should read besides the reason the model gets: d.userMessage when it says something
 * the reason does not (a canary block tells the model only the policy line and keeps the alert for the person).
 */
function denyUserAlert(d) {
  return d && typeof d.userMessage === 'string' && d.userMessage && d.userMessage !== d.message ? d.userMessage : undefined;
}

/** The text shown to the person on a deny: the reason, then the alert meant only for them. */
function denyUserText(d) {
  return [(d && d.message) || 'Blocked by zn', denyUserAlert(d)].filter(Boolean).join(' ');
}

module.exports = { askAsDeny, isPlainAsk, askUserAlert, denyUserAlert, denyUserText };
