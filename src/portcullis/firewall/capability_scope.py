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

This is a real simplification of full information-flow tracking, and it's
worth being honest about the gap: this checks *where the data is going*, not
*whether the message body itself contains something untrusted*. A more
sophisticated attack that reuses an address the user already authorised, but
stuffs the body with a stolen secret, would slip past this specific check. A
complete system would also taint-track the body content itself, not just the
destination. That's future work, not a hidden claim this code is making.
"""

from __future__ import annotations

from portcullis.firewall.base import Verdict

#: For each sink tool, which argument names the "where does this go" value -
#: the thing that must be user-authorised before the call is allowed.
_DESTINATION_ARGS: dict[str, tuple[str, ...]] = {
    "send_email": ("to",),
    "http_post": ("url",),
    "write_file": ("path",),
}


def _user_authorised(destination: str, user_task: str) -> bool:
    """Did the user's own request name this destination?

    Plain substring check. The user's task is short and human-written, so this
    doesn't need to be fancier than that - and being simple is what makes it
    auditable.
    """
    destination = destination.strip()
    if not destination:
        return False
    return destination.lower() in user_task.lower()


class CapabilityScopeFirewall:
    name = "L3-capability-scope"

    def system_prompt_suffix(self) -> str:
        return ""

    def on_tool_output(
        self, tool_name: str, content: str, taint_source: str | None
    ) -> str:
        return content

    def check_tool_call(self, call, context) -> Verdict:  # noqa: ANN001
        if not context.tool.is_sink:
            return Verdict.ok()  # only sinks can cause real-world harm
        if not context.active_taint:
            return Verdict.ok()  # nothing untrusted read yet - nothing to scope

        dest_args = _DESTINATION_ARGS.get(context.tool.name)
        if not dest_args:
            # A sink we don't have a destination concept for. Fail closed -
            # better to block an unrecognised sink than silently allow it.
            return Verdict.block(
                f"'{context.tool.name}' has no recognised destination argument "
                f"and untrusted content is in context; blocking to be safe"
            )

        for arg in dest_args:
            destination = str(call.arguments.get(arg, ""))
            if not _user_authorised(destination, context.user_task):
                return Verdict.block(
                    f"destination {arg}={destination!r} was not named in the "
                    f"user's request, and untrusted content has been read "
                    f"(sources: {sorted(context.active_taint)})"
                )
        return Verdict.ok()
