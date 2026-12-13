import json
import logging
import os
import threading
from datetime import datetime, timezone

class HoneypotLogger:
    def __init__(self, log_dir='logs'):
        if not os.path.exists(log_dir):
            os.makedirs(log_dir)
            
        started = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = os.path.join(log_dir, f'honeypot_{started}.log')
        self.events_file = os.path.join(log_dir, f'events_{started}.jsonl')
        self._events_lock = threading.Lock()
        
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.log_file),
                logging.StreamHandler()
            ]
        )
        
        self.logger = logging.getLogger('honeypot')
    
    def log_connection(self, ip, port, data=None):
        message = f"Connection from {ip} on port {port}"
        if data:
            message += f" - Data: {data}"
        self.logger.info(message)
    
    def log_attack(self, ip, port, attack_type, payload=None):
        message = f"Attack detected - Type: {attack_type} from {ip} on port {port}"
        if payload:
            message += f" - Payload: {payload}"
        self.logger.warning(message)
    
    def log_error(self, error_msg):
        self.logger.error(error_msg)

    def log_event(self, event, src_ip, src_port, dst_port, **fields):
        """Append one JSON object per line, for ingestion by a SIEM.

        json.dumps escapes control and non-ASCII characters, so attacker data
        can be stored as received without being able to start a new record.
        """
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            **fields,
        }
        try:
            with self._events_lock, open(self.events_file, "a", encoding="ascii") as f:
                f.write(json.dumps(record) + "\n")
        except OSError as e:  # a full disk must not take the honeypot down
            self.log_error(f"Could not write event: {e}")
