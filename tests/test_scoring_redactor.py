"""D-126: scoring must never change what a later agent is shown (D-117 lesson, owner D-125).

The legacy H1-H8 scorer (agent_eval.claim_checks -> _h_view) redacted events with the HARNESS redactor, so a label minted
while scoring session 1 shifted the label numbers session 2's agent saw. This test makes that observable: two identity
values in two incidents; session 1 only submits (sees nothing); session 2 reads the other incident.
"""
import os
import tempfile

from sentinelai import agent_eval as E
from sentinelai.redact import Redactor
from tests.test_agent_eval import A1, A2, DEV, EV
from tests.test_observability import Synthetic

NAME_A, NAME_B = "QZXWVAAA", "QZXWVBBB"


class TestScoringNeverRenumbersAgentLabels(Synthetic):
    def _ctx(self, dest):
        red = Redactor([("person_name", NAME_A), ("person_name", NAME_B)])
        ctx = E.make_ctx(self.out, [DEV], dest, red, self.rag)
        ctx["data"].events[EV["1"]] = dict(ctx["data"].events[EV["1"]], cmdline=f"login {NAME_A}")   # incident A1
        ctx["data"].events[EV["3"]] = dict(ctx["data"].events[EV["3"]], cmdline=f"login {NAME_B}")   # incident A2
        return ctx

    @staticmethod
    def _submit_only(task, call):
        call("submit_explanation", incident_id=task["incident_id"], verdict="malicious", claim="See the event.",
             evidence=[EV["1"]])

    @staticmethod
    def _reader(seen):
        def agent(task, call):
            r = call("get_events", incident_id=task["incident_id"], limit=10)
            seen.extend(e.get("cmdline") for e in r["result"]["data"])
        return agent

    def test_second_agent_sees_the_labels_a_fresh_harness_shows(self):
        tasks = {t["incident_id"]: t for t in E.build_tasks(self.out, DEV, n_benign=1)}
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(os.path.join(tmp, "a"))
            E.run_session("s1", tasks[A1], None, ctx, agent_factory=lambda sid: self._submit_only)
            self.assertEqual(ctx["redactor"].labels, {}, "scoring minted labels in the harness redactor")
            after_scoring = []
            E.run_session("s2", tasks[A2], None, ctx, agent_factory=lambda sid: self._reader(after_scoring))
            fresh_ctx, fresh = self._ctx(os.path.join(tmp, "b")), []
            E.run_session("s2", tasks[A2], None, fresh_ctx, agent_factory=lambda sid: self._reader(fresh))
        self.assertTrue(fresh)
        self.assertEqual(after_scoring, fresh)
