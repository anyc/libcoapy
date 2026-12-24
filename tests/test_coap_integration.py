import importlib
import socket
import threading
import unittest

from libcoapy import CoapContext, CoapResource


session_module = importlib.import_module("libcoapy.CoapSession")


class CoapClientServerIntegrationTest(unittest.TestCase):
    def test_client_request_receives_server_response(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        server_context = CoapContext()
        client_context = None
        server_thread = None
        original_set_app_data2 = getattr(session_module, "coap_session_set_app_data2", None)
        original_uri_into_optlist = getattr(session_module, "coap_uri_into_optlist", None)
        if original_uri_into_optlist is None:
            # Older libcoap versions accept an omitted Uri-Host for this local request.
            session_module.coap_uri_into_optlist = lambda *args: None
        if original_set_app_data2 is None:
            # Debian's libcoap 4.3.4 predates the callback variant. Keep app data
            # alive through the contexts and use the equivalent older API there.
            session_module.coap_session_set_app_data2 = (
                lambda ll_session, app_data, callback: session_module.coap_session_set_app_data(
                    ll_session, app_data
                )
            )
        try:
            server_context.addEndpoint(f"coap://127.0.0.1:{port}")

            def handle_request(resource, session, request, query, response):
                response.payload = b"pong"

            resource = CoapResource(server_context, "", observable=False)
            resource.addHandler(handle_request)
            server_context.addResource(resource)

            server_thread = threading.Thread(
                target=server_context.loop,
                kwargs={"timeout_ms": 5000, "io_timeout_ms": 50},
                daemon=True,
            )
            server_thread.start()

            client_context = CoapContext()
            session = client_context.newSession(f"coap://127.0.0.1:{port}")
            response = session.request(timeout_ms=2000, io_timeout_ms=50)

            self.assertEqual(response.payload, b"pong")
        finally:
            server_context.stop_loop()
            if server_thread is not None:
                server_thread.join(timeout=1)
            if client_context is not None:
                client_context.release()
            server_context.release()
            if original_set_app_data2 is None:
                del session_module.coap_session_set_app_data2
            if original_uri_into_optlist is None:
                del session_module.coap_uri_into_optlist


if __name__ == "__main__":
    unittest.main()
