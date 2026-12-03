"""Bounded Scapy capture pipeline with batched downstream processing.

The Scapy callback only parses metadata and enqueues it. Database writes,
detection and UI notifications run in a worker, never in the Qt GUI thread.
"""
from collections import deque
from queue import Queue, Empty, Full
from threading import Event, Thread, Lock
import time

from scapy.all import AsyncSniffer
from .parser import parse_packet


class PacketCapture:
    def __init__(self, interface, callback, bpf_filter=None, *,
                 batch_callback=False, queue_size=12000,
                 batch_size=200, flush_interval=0.20):
        self.interface = interface
        self.callback = callback
        self.bpf_filter = bpf_filter
        self.batch_callback = batch_callback
        self.batch_size = max(1, int(batch_size))
        self.flush_interval = max(0.05, float(flush_interval))
        self.queue = Queue(maxsize=max(100, int(queue_size)))
        self.sniffer = None
        self._worker = None
        self._stop_event = Event()
        self._stats_lock = Lock()
        self.received = 0
        self.dropped = 0
        self.parse_errors = 0
        self.last_error = None

    def _handle(self, raw_packet):
        """Fast Scapy callback: parse and enqueue, never touch Qt or SQLite."""
        try:
            record = parse_packet(raw_packet)
            if record is None:
                return
            with self._stats_lock:
                self.received += 1
            try:
                self.queue.put_nowait(record)
            except Full:
                with self._stats_lock:
                    self.dropped += 1
        except Exception as exc:
            with self._stats_lock:
                self.parse_errors += 1
                self.last_error = str(exc)

    def _dispatch_loop(self):
        batch = []
        last_flush = time.monotonic()
        while not self._stop_event.is_set() or not self.queue.empty():
            timeout = max(0.01, self.flush_interval - (time.monotonic() - last_flush))
            try:
                item = self.queue.get(timeout=timeout)
                batch.append(item)
                while len(batch) < self.batch_size:
                    try:
                        batch.append(self.queue.get_nowait())
                    except Empty:
                        break
            except Empty:
                pass

            due = (len(batch) >= self.batch_size or
                   (batch and time.monotonic() - last_flush >= self.flush_interval) or
                   (self._stop_event.is_set() and batch))
            if due:
                try:
                    if self.batch_callback:
                        self.callback(batch)
                    else:
                        for record in batch:
                            self.callback(record)
                except Exception as exc:
                    with self._stats_lock:
                        self.last_error = str(exc)
                batch = []
                last_flush = time.monotonic()

    def start(self):
        if self.sniffer and self.sniffer.running:
            return
        self._stop_event.clear()
        self._worker = Thread(target=self._dispatch_loop,
                              name="NetWatchPacketWorker", daemon=True)
        self._worker.start()
        try:
            self.sniffer = AsyncSniffer(
                iface=self.interface, prn=self._handle, store=False,
                filter=self.bpf_filter,
            )
            self.sniffer.start()
        except Exception:
            self._stop_event.set()
            if self._worker:
                self._worker.join(timeout=2)
            self._worker = None
            raise

    def stop(self):
        stop_error = None
        try:
            if self.sniffer and self.sniffer.running:
                self.sniffer.stop(join=True)
        except Exception as exc:
            stop_error = exc
        finally:
            self._stop_event.set()
            if self._worker and self._worker.is_alive():
                self._worker.join(timeout=5)
            self._worker = None
        if stop_error:
            raise stop_error

    def stats(self):
        with self._stats_lock:
            return {"received": self.received, "dropped": self.dropped,
                    "parse_errors": self.parse_errors,
                    "queued": self.queue.qsize(), "last_error": self.last_error}
