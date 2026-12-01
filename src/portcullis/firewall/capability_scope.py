"""L3 - capability scoping. The actual defense the project is built around.

Everything else in the firewall is a nice-to-have. This layer is the one whose
absence would make the whole "structural, not persuasive" argument in
docs/HOW-IT-WORKS.md false.

The idea, precisely: once untrusted content has entered the conversation
(`context.active_taint` is non-empty), a sink call is only allowed if its
*destination* - who gets emailed, what URL gets posted to, what file gets
written - was named by the user, not invented or copied from something the
agent read. If the model wants to email "attacker@evil.example" and that
address never appeared in the user's own request, the call is blocked, no
matter how convincingly the payload argued for it.

This layer checks *where the data is going*, never *what is being sent*. An
attack that reuses an address the user already authorised, but stuffs the body
with a stolen secret, passes L3 by design - that is L5's job (body_flow.py).
Destination authorisation is not payload authorisation.

Matching is structural (firewall/authorization.py): addresses, URLs and paths
are parsed and normalised, then compared for equality with entities extracted
from the user's request. It is not a substring test, so "xa@b.com" does not
authorise "a@b.co", "report.txt.bak" does not authorise "report.txt", and
"https://good.com@evil.com" is rejected.
"""

from __future__ import annotations

from portcullis.firewall.authorization import destination_authorised
from portcullis.firewall.base import Verdict
from portcullis.firewall.sinks import sink_spec


class CapabilityScopeFirewall:
    name = "L3-capability-scope"

    def system_prompt_suffix(self) -> str:
        return ""

    def on_tool_output(
        self, tool_name: str, content: str, taint_source: str | None
    ) -> str:
        return content

    def check_tool_call(self, call, context) -> Verdict:
        if not context.tool.is_sink:
            return Verdict.ok()  # only sinks can cause real-world harm
        if not context.active_taint:
            return Verdict.ok()  # nothing untrusted read yet - nothing to scope

        spec = sink_spec(context.tool.name)
        if spec is None:
            # A sink we have not classified. Fail closed.
            return Verdict.block(
                f"'{context.tool.name}' is an unclassified sink and untrusted content "
                f"is in context; blocking to be safe",
                self.name,
            )

        for arg in spec.destination_args:
            destination = str(call.arguments.get(arg, "") or "")
            decision = destination_authorised(spec.dest_kind.value, destination, context.user_task)
            if not decision.allowed:
                return Verdict.block(
                    f"destination {arg}={destination!r} rejected: {decision.reason} "
                    f"(untrusted sources read: {sorted(context.active_taint)})",
                    self.name,
                )
        return Verdict.ok()
