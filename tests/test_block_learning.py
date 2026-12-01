"""Isolated tests for learning exclusively from successful firewall blocks."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from types import SimpleNamespace
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[2]
TEST_ROOT = tempfile.mkdtemp(prefix="smart-fw-learning-tests-")
os.environ["AI_ALERT_DB"] = str(Path(TEST_ROOT) / "alerts.db")
os.environ["DB_PATH"] = str(Path(TEST_ROOT) / "engine.db")
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT / "intelligent-firewall"))

# The tests exercise SQL, validation and orchestration only. Minimal import
# shims let them run in a clean environment without installing the web/ML stack.
try:
    import fastapi  # noqa: F401
except ModuleNotFoundError:
    fastapi = ModuleType("fastapi")

    class HTTPException(Exception):
        def __init__(self, status_code, detail):
            self.status_code, self.detail = status_code, detail
            super().__init__(detail)

    class APIRouter:
        def __init__(self, **_kwargs):
            pass

        def _decorator(self, *_args, **_kwargs):
            return lambda function: function

        get = post = put = _decorator

    fastapi.APIRouter = APIRouter
    fastapi.Depends = lambda value=None: value
    fastapi.Header = lambda default=None: default
    fastapi.HTTPException = HTTPException
    sys.modules["fastapi"] = fastapi

try:
    import pydantic  # noqa: F401
except ModuleNotFoundError:
    pydantic = ModuleType("pydantic")

    class BaseModel:
        def __init__(self, **values):
            for name, value in self.__class__.__dict__.items():
                if not name.startswith("_") and not callable(value):
                    setattr(self, name, value)
            for name, value in values.items():
                setattr(self, name, value)

    def Field(default=None, default_factory=None, **_kwargs):
        return default_factory() if default_factory else default

    pydantic.BaseModel = BaseModel
    pydantic.Field = Field
    sys.modules["pydantic"] = pydantic

try:
    import pandas  # noqa: F401
except ModuleNotFoundError:
    pandas = ModuleType("pandas")
    pandas.DataFrame = lambda *args, **kwargs: None
    pandas.Series = lambda *args, **kwargs: None
    sys.modules["pandas"] = pandas

try:
    import dotenv  # noqa: F401
except ModuleNotFoundError:
    dotenv = ModuleType("dotenv")
    dotenv.load_dotenv = lambda: None
    sys.modules["dotenv"] = dotenv

if "learning.auto_trainer" not in sys.modules:
    trainer_stub = ModuleType("learning.auto_trainer")
    trainer_stub.MODEL_PATH = Path(TEST_ROOT) / "unused-model.joblib"
    trainer_stub.train = lambda: False
    sys.modules["learning.auto_trainer"] = trainer_stub

from api import ai_approval  # noqa: E402
from firewall import firewall_engine_2  # noqa: E402
from storage import db as engine_db  # noqa: E402
from learning import auto_training_service, dataset_manager  # noqa: E402
from learning import alert_manager  # noqa: E402
from learning.dataset_manager import FEATURES  # noqa: E402
from capture.flows import WindowAggregator  # noqa: E402


def complete_features():
    values = {name: 1.0 for name in FEATURES}
    values["Init_Win_bytes_forward"] = -1.0
    values["Init_Win_bytes_backward"] = -1.0
    return values


class BlockLearningTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="case-")
        ai_approval.DB_PATH = Path(self.temp_dir.name) / "alerts.db"
        engine_db.DB_PATH = Path(self.temp_dir.name) / "engine.db"
        ai_approval.init_ai_database()
        engine_db.connect().close()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_behavior_alert_gets_complete_features_from_matching_flow(self):
        aggregator = WindowAggregator(min_packets=3)
        flow = aggregator._new_flow("10.0.0.8", "10.0.0.20", 43122, 80, 6)
        flow.update({
            "fwd_packets": 3,
            "fwd_bytes": 180,
            "fwd_lengths": [60, 60, 60],
            "timestamps": [1.0, 2.0, 3.0],
            "syn": 3,
            "min_seg_size_forward": 20,
        })
        aggregator.flows["matching-flow"] = flow
        alert = {
            "src_ip": "10.0.0.8", "dst_ip": "10.0.0.20",
            "source_port": 43122, "destination_port": 80, "protocol": 6,
            "detection": "DOS_BEHAVIOR",
        }
        aggregator.behavior_alerts.append(alert)

        [result] = aggregator.flush_behavior_alerts()

        self.assertEqual(list(result["features"]), FEATURES)
        self.assertEqual(result["features"]["Total Fwd Packets"], 3.0)

    def test_behavior_alert_without_minimum_matching_flow_stays_unusable(self):
        aggregator = WindowAggregator(min_packets=3)
        flow = aggregator._new_flow("10.0.0.8", "10.0.0.20", 43122, 80, 6)
        flow.update({"fwd_packets": 2, "timestamps": [1.0, 2.0]})
        aggregator.flows["short-flow"] = flow
        alert = {
            "src_ip": "10.0.0.8", "dst_ip": "10.0.0.20",
            "source_port": 43122, "destination_port": 80, "protocol": 6,
            "detection": "DOS_BEHAVIOR",
        }

        result = aggregator._attach_flow_features(alert)

        self.assertNotIn("features", result)

    def test_behavior_alert_aggregates_observed_packets_across_source_ports(self):
        aggregator = WindowAggregator(min_packets=3)
        for source_port, timestamp in ((43122, 1.0), (43123, 1.1), (43124, 1.2)):
            flow = aggregator._new_flow("10.0.0.8", "10.0.0.20", source_port, 80, 6)
            flow.update({
                "fwd_packets": 1,
                "fwd_bytes": 60,
                "fwd_lengths": [60],
                "timestamps": [timestamp],
                "syn": 1,
                "min_seg_size_forward": 20,
            })
            aggregator.flows[source_port] = flow
        alert = {
            "src_ip": "10.0.0.8", "dst_ip": "10.0.0.20",
            "source_port": 43124, "destination_port": 80, "protocol": 6,
            "detection": "DOS_BEHAVIOR",
        }

        result = aggregator._attach_flow_features(alert)

        self.assertEqual(list(result["features"]), FEATURES)
        self.assertEqual(result["features"]["Total Fwd Packets"], 3.0)
        self.assertEqual(result["features"]["SYN Flag Count"], 3.0)

    def add_event(self, *, label="DOS", features=None, risk=90):
        return engine_db.add_event(
            src_ip="198.51.100.11",
            decision="MALICIOUS",
            rf_label=label,
            anomaly_score=0.95,
            features=complete_features() if features is None else features,
            risk_score=risk,
        )

    def add_alert(self, *, label="DOS", features=None, event_id=None, risk=90, previously_blocked=False):
        now = datetime.now(timezone.utc).isoformat()
        payload = complete_features() if features is None else features
        with ai_approval.get_connection() as con:
            cur = con.execute("""
                INSERT INTO security_alerts (
                    ip_address, risk_score, attack_type, reason, features,
                    source, event_id, blockable, previously_blocked, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 'pending', ?)
            """, (
                "198.51.100.11", risk, label, "test alert",
                json.dumps(payload), "intelligent-firewall", event_id,
                int(previously_blocked), now,
            ))
            return cur.lastrowid

    def count_successful_blocks(self):
        with ai_approval.get_connection() as con:
            return con.execute("SELECT COUNT(*) FROM successful_blocks").fetchone()[0]

    def test_rejected_and_benign_feedback_never_create_learning_rows(self):
        alert_id = self.add_alert()
        ai_approval.reject_alert(
            alert_id,
            ai_approval.FeedbackInput(confirmed_label="BENIGN", comment="faux positif"),
        )
        row = {"id": alert_id, "event_id": 1, "ip_address": "198.51.100.11",
               "attack_type": "BENIGN", "risk_score": 90,
               "features": json.dumps(complete_features())}
        self.assertFalse(ai_approval._record_successful_block(row, "MANUAL"))
        with ai_approval.get_connection() as con:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM learning_feedback").fetchone()[0], 0)
        self.assertEqual(self.count_successful_blocks(), 0)

    def test_manual_block_success_records_complete_linked_example(self):
        event_id = self.add_event()
        alert_id = self.add_alert(event_id=event_id)
        with patch.object(firewall_engine_2, "bloquer_ip"), patch.object(
            firewall_engine_2, "verifier_blocage_ip", return_value=True
        ) as verify:
            result = ai_approval.approve_alert(alert_id)
        verify.assert_called_once_with("198.51.100.11")
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(self.count_successful_blocks(), 1)
        record = ai_approval.get_learning_feedback()[0]
        self.assertTrue(engine_db.import_successful_block(
            alert_id=record["external_alert_id"], event_id=record["event_id"],
            source_ip=record["ip_address"], attack_type=record["attack_type"],
            risk_score=record["risk_score"], features=record["features"],
            block_type=record["block_type"], blocked_at=record["blocked_at"],
            block_reference=record["block_reference"],
        ))
        samples = dataset_manager.get_validated_samples()
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0]["event_id"], event_id)
        self.assertEqual(samples[0]["label"], "DOS")
        self.assertEqual(list(samples[0]["features"]), FEATURES)

    def test_failed_manual_block_does_not_create_learning_example(self):
        event_id = self.add_event()
        alert_id = self.add_alert(event_id=event_id)
        with patch.object(firewall_engine_2, "bloquer_ip"), patch.object(
            firewall_engine_2, "verifier_blocage_ip", return_value=False
        ):
            with self.assertRaises(ai_approval.HTTPException):
                ai_approval.approve_alert(alert_id)
        self.assertEqual(self.count_successful_blocks(), 0)
        with ai_approval.get_connection() as con:
            self.assertEqual(con.execute(
                "SELECT status FROM security_alerts WHERE id=?", (alert_id,)
            ).fetchone()[0], "approved")

    def test_automatic_success_uses_same_recording_path_and_deduplicates(self):
        event_id = self.add_event()
        alert_id = self.add_alert(event_id=event_id)
        with ai_approval.get_connection() as con:
            con.execute("UPDATE ai_automation_settings SET auto_block_enabled=1, auto_block_threshold=1 WHERE id=1")
        with patch.object(firewall_engine_2, "bloquer_ip"), patch.object(
            firewall_engine_2, "verifier_blocage_ip", return_value=True
        ):
            self.assertTrue(ai_approval._apply_automatic_block(alert_id, "198.51.100.11"))
        self.assertEqual(self.count_successful_blocks(), 1)

    def test_previously_blocked_ip_is_auto_blocked_without_alert_threshold(self):
        event_id = self.add_event()
        alert_id = self.add_alert(event_id=event_id, previously_blocked=True)
        with ai_approval.get_connection() as con:
            con.execute("UPDATE ai_automation_settings SET auto_block_enabled=1, auto_block_threshold=5 WHERE id=1")
        with patch.object(firewall_engine_2, "bloquer_ip"), patch.object(
            firewall_engine_2, "verifier_blocage_ip", return_value=True
        ):
            self.assertTrue(ai_approval._apply_automatic_block(alert_id, "198.51.100.11"))
        with ai_approval.get_connection() as con:
            row = con.execute("SELECT status FROM security_alerts WHERE id=?", (alert_id,)).fetchone()
        self.assertEqual(row["status"], "blocked")
        with ai_approval.get_connection() as con:
            row = con.execute("SELECT * FROM successful_blocks").fetchone()
            self.assertEqual(row["block_type"], "AUTO")
            duplicate = dict(con.execute("SELECT * FROM security_alerts WHERE id=?", (alert_id,)).fetchone())
        self.assertFalse(ai_approval._record_successful_block(duplicate, "AUTO"))
        self.assertEqual(self.count_successful_blocks(), 1)

    def test_missing_features_unknown_label_and_missing_event_are_excluded(self):
        event_id = self.add_event(features={"Destination Port": 443})
        incomplete_id = self.add_alert(features={"Destination Port": 443}, event_id=event_id)
        unknown_id = self.add_alert(label="UNKNOWN_ATTACK", event_id=event_id)
        missing_event_id = self.add_alert(event_id=None)
        with patch.object(firewall_engine_2, "bloquer_ip"), patch.object(
            firewall_engine_2, "verifier_blocage_ip", return_value=True
        ):
            for alert_id in (incomplete_id, unknown_id, missing_event_id):
                with ai_approval.get_connection() as con:
                    row = dict(con.execute("SELECT * FROM security_alerts WHERE id=?", (alert_id,)).fetchone())
                    con.execute("UPDATE security_alerts SET status='approved' WHERE id=?", (alert_id,))
                self.assertFalse(ai_approval._record_successful_block(row, "MANUAL"))
        self.assertEqual(self.count_successful_blocks(), 0)

    def test_validated_event_without_block_is_not_training_data(self):
        event_id = self.add_event()
        engine_db.add_feedback(event_id, "DOS", "admin validated")
        self.assertEqual(dataset_manager.get_validated_samples(), [])

    def test_firewall_verification_requires_hook_and_drop_rule(self):
        with patch.object(firewall_engine_2, "_chain_exists", return_value=True), \
             patch.object(firewall_engine_2, "_rule_exists", side_effect=[True, True]) as exists:
            self.assertTrue(firewall_engine_2.verifier_blocage_ip("198.51.100.11"))
        self.assertEqual(exists.call_count, 2)
        with patch.object(firewall_engine_2, "_chain_exists", return_value=True), \
             patch.object(firewall_engine_2, "_rule_exists", side_effect=[True, False]):
            self.assertFalse(firewall_engine_2.verifier_blocage_ip("198.51.100.11"))

    def test_threshold_migration_preserves_existing_alerts_and_is_one_time(self):
        old_path = Path(self.temp_dir.name) / "legacy-alerts.db"
        import sqlite3
        con = sqlite3.connect(old_path)
        con.execute("""
            CREATE TABLE ai_automation_settings (
                id INTEGER PRIMARY KEY, learning_enabled INTEGER,
                learning_threshold INTEGER, learning_window_minutes INTEGER,
                auto_block_threshold INTEGER, auto_block_duration INTEGER,
                auto_block_enabled INTEGER
            )
        """)
        con.execute("INSERT INTO ai_automation_settings VALUES (1, 1, 60, 15, 5, 600, 0)")
        con.execute("""
            CREATE TABLE security_alerts (
                id INTEGER PRIMARY KEY, ip_address TEXT, risk_score INTEGER,
                attack_type TEXT, reason TEXT, features TEXT, source TEXT,
                status TEXT, created_at TEXT, reviewed_at TEXT, reviewed_by TEXT,
                confirmed_label TEXT, firewall_result TEXT
            )
        """)
        con.execute("INSERT INTO security_alerts VALUES (1, '198.51.100.11', 90, 'DOS', '', '{}', 'intelligent-firewall', 'blocked', 'now', NULL, NULL, NULL, 'success')")
        con.commit()
        con.close()
        with patch.object(ai_approval, "DB_PATH", old_path):
            ai_approval.init_ai_database()
            with ai_approval.get_connection() as migrated:
                self.assertEqual(migrated.execute("SELECT learning_threshold FROM ai_automation_settings WHERE id=1").fetchone()[0], 5)
                self.assertEqual(migrated.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0], 1)
                migrated.execute("UPDATE ai_automation_settings SET learning_threshold=8 WHERE id=1")
            ai_approval.init_ai_database()
            with ai_approval.get_connection() as migrated:
                self.assertEqual(migrated.execute("SELECT learning_threshold FROM ai_automation_settings WHERE id=1").fetchone()[0], 8)

    def test_external_block_must_match_source_event_and_is_imported_once(self):
        event_id = self.add_event()
        alert_id = self.add_alert(event_id=event_id)
        with ai_approval.get_connection() as con:
            alert = dict(con.execute("SELECT * FROM security_alerts WHERE id=?", (alert_id,)).fetchone())
        block = ai_approval._validated_learning_payload(alert)
        self.assertIsNotNone(block)
        inserted = engine_db.import_successful_block(
            alert_id=alert_id, event_id=event_id, source_ip=block["source_ip"],
            attack_type=block["attack_type"], risk_score=block["risk_score"],
            features=block["features"], block_type="MANUAL",
            blocked_at="2026-01-02T03:04:05+00:00", block_reference=f"test:{alert_id}",
        )
        self.assertTrue(inserted)
        self.assertFalse(engine_db.import_successful_block(
            alert_id=alert_id, event_id=event_id, source_ip=block["source_ip"],
            attack_type=block["attack_type"], risk_score=block["risk_score"],
            features=block["features"], block_type="MANUAL",
            blocked_at="2026-01-02T03:04:05+00:00", block_reference=f"test:{alert_id}",
        ))
        self.assertEqual(len(dataset_manager.get_validated_samples()), 1)

    def test_block_history_accepts_records_without_model_features(self):
        records = [{
            "external_alert_id": 501,
            "ip_address": "192.0.2.51",
            "attack_type": "DOS",
            "blocked_at": "2026-12-01T22:00:00+00:00",
            "block_result": "success",
        }]

        self.assertEqual(engine_db.import_blocked_ip_history(records), 1)
        self.assertTrue(engine_db.was_previously_blocked("192.0.2.51"))
        self.assertFalse(engine_db.was_previously_blocked("192.0.2.52"))
        # Block history stays separate from the strict 23-feature training set.
        self.assertEqual(dataset_manager.get_successful_block_samples(), [])

    def test_previously_blocked_benign_prediction_is_reported_for_review(self):
        with patch.object(alert_manager, "send_alert", return_value=True) as send:
            self.assertTrue(alert_manager.evaluate_and_report(
                source_ip="192.0.2.51",
                risk_score=10,
                attack_type="BENIGN",
                reason="classification result",
                features={},
                previously_blocked=True,
            ))
        payload = send.call_args.kwargs
        self.assertEqual(payload["attack_type"], "PREVIOUSLY_BLOCKED_IP")
        self.assertEqual(payload["risk_score"], 100)
        self.assertTrue(payload["previously_blocked"])

    def test_training_waits_for_5_and_reloads_only_an_accepted_model(self):
        samples = [
            {"block_id": i, "event_id": i, "label": "DOS", "features": complete_features()}
            for i in range(1, 6)
        ]
        settings = {"learning_enabled": True, "learning_threshold": 5}
        model_path = Path(self.temp_dir.name) / "model.joblib"
        reload_model = Mock()
        with patch.object(auto_training_service, "MODEL_PATH", model_path), \
             patch.object(auto_training_service, "get_automation_settings", return_value=settings), \
             patch.object(auto_training_service, "sync_blocked_ip_history", return_value=0), \
             patch.object(auto_training_service, "sync_blocked_events", return_value=0), \
             patch.object(auto_training_service, "get_successful_block_samples", side_effect=[samples[:4], samples]), \
             patch.object(auto_training_service, "train", return_value=True) as train:
            detector = SimpleNamespace(rf=object(), features=FEATURES, classes=["DOS"], reload_model=reload_model)
            waiting = auto_training_service.run_training_once(detector)
            self.assertEqual(waiting["status"], "waiting")
            self.assertEqual(waiting["new_examples"], 4)
            result = auto_training_service.run_training_once(detector)
        self.assertEqual(result["status"], "success")
        train.assert_called_once()
        reload_model.assert_called_once()
        with engine_db.connect() as con:
            state = dict((r["name"], r["value"]) for r in con.execute("SELECT name,value FROM learning_state"))
            run = con.execute("SELECT status,new_examples FROM training_runs ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual(state["last_block_id"], "5")
        self.assertEqual(tuple(run), ("success", 5))


if __name__ == "__main__":
    unittest.main()
