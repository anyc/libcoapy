import asyncio
import ctypes
import gc
import importlib
import types
import unittest
from unittest.mock import Mock, patch


session_module = importlib.import_module("libcoapy.CoapSession")
pdu_module = importlib.import_module("libcoapy.CoapPDU")
context_module = importlib.import_module("libcoapy.CoapContext")


class FakePDU:
	def __init__(self, token, code):
		self.token = token
		self.code = code
		self.persisted = False

	def make_persistent(self):
		self.persisted = True


class ResponseFactory:
	@classmethod
	def createFrom(cls, pdu, session):
		return pdu


class RequestFactory:
	@classmethod
	def createFrom(cls, pdu, session):
		return pdu


class CoapContextPSKCallbackTest(unittest.TestCase):
	def setUp(self):
		self.session = types.SimpleNamespace()
		self.ctx = types.SimpleNamespace(psk_hint="server hint", psk_key="secret")
		self.get_app_data = patch.object(
			context_module,
			"coap_session_get_app_data",
			return_value=self.session,
		)
		self.get_app_data_mock = self.get_app_data.start()

	def tearDown(self):
		self.get_app_data.stop()

	def test_sni_callback_keeps_result_and_buffers_alive_on_python_session(self):
		address = context_module.CoapContext._verify_psk_sni_callback(
			ctypes.c_char_p(b"example"), 1234, self.ctx
		)
		gc.collect()

		result = ctypes.cast(
			address,
			ctypes.POINTER(context_module.coap_dtls_spsk_info_t),
		).contents
		self.assertEqual(ctypes.string_at(result.hint.s, result.hint.length), b"server hint")
		self.assertEqual(ctypes.string_at(result.key.s, result.key.length), b"secret")
		self.assertEqual(
			ctypes.addressof(self.session.dtls_spsk_sni_cb_data[0]),
			ctypes.addressof(result),
		)
		self.get_app_data_mock.assert_called_once_with(1234)

	def test_identity_callback_keeps_result_and_buffer_alive_on_python_session(self):
		address = context_module.CoapContext._verify_id_callback(
			ctypes.POINTER(context_module.coap_bin_const_t)(), 5678, self.ctx
		)
		gc.collect()

		result = ctypes.cast(
			address,
			ctypes.POINTER(context_module.coap_bin_const_t),
		).contents
		self.assertEqual(ctypes.string_at(result.s, result.length), b"secret")
		self.assertEqual(
			ctypes.addressof(self.session.dtls_spsk_id_cb_data[0]),
			ctypes.addressof(result),
		)
		self.get_app_data_mock.assert_called_once_with(5678)


class CoapClientPSKCallbackTest(unittest.TestCase):
	def test_identity_hint_callback_keeps_result_and_buffers_alive(self):
		ctx = types.SimpleNamespace(
			psk_hint="client identity",
			psk_key="client secret",
			dtls_psk=types.SimpleNamespace(),
		)
		server_hint = context_module.coap_str_const_t("server hint")

		address = session_module.CoapClientSession._validate_ih_call_back(
			ctypes.pointer(server_hint), 1234, ctx
		)
		gc.collect()

		result = ctypes.cast(
			address,
			ctypes.POINTER(context_module.coap_dtls_cpsk_info_t),
		).contents
		self.assertEqual(
			ctypes.string_at(result.identity.s, result.identity.length),
			b"client identity",
		)
		self.assertEqual(
			ctypes.string_at(result.key.s, result.key.length),
			b"client secret",
		)
		self.assertEqual(
			ctypes.addressof(ctx.dtls_psk.cb_data._obj),
			ctypes.addressof(result),
		)


class CoapSessionResponseHandlerTest(unittest.TestCase):
	def setUp(self):
		self.response_class = session_module.CoapPDUResponse
		self.request_class = session_module.CoapPDURequest
		session_module.CoapPDUResponse = ResponseFactory
		session_module.CoapPDURequest = RequestFactory

		self.loop = asyncio.new_event_loop()
		self.session = object.__new__(session_module.CoapSession)
		self.session.ctx = types.SimpleNamespace(_loop=self.loop)
		self.session.token_handlers = {}

	def tearDown(self):
		session_module.CoapPDUResponse = self.response_class
		session_module.CoapPDURequest = self.request_class
		self.loop.close()

	def test_async_callback_receives_final_response_after_handler_removal(self):
		token = 2
		callback_calls = []

		async def callback(session, tx_pdu, rx_pdu, mid, callback_data):
			callback_calls.append((session, tx_pdu, rx_pdu, mid, callback_data))

		original_request = FakePDU(token, None)
		transmitted_request = FakePDU(token, None)
		response = FakePDU(
			token,
			session_module.coap_pdu_code_t.COAP_RESPONSE_CODE_CHANGED,
		)
		self.session.token_handlers[token] = {
			"tx_pdu": original_request,
			"handler": callback,
			"handler_data": "callback data",
		}

		self.session.responseHandler(transmitted_request, response, 2)
		self.loop.run_until_complete(asyncio.sleep(0))

		self.assertNotIn(token, self.session.token_handlers)
		self.assertEqual(
			callback_calls,
			[(self.session, original_request, response, 2, "callback data")],
		)


class CoapSessionQueryTest(unittest.TestCase):
	def test_query_uses_create_request_for_payload_callback(self):
		session = object.__new__(session_module.CoapSession)
		created_requests = []
		response = object()

		class FakeObserver:
			def __init__(self):
				self.observing = False

			async def __anext__(self):
				return response

		class FakeRequest:
			def __init__(self):
				self.send = Mock()
				self.make_persistent = Mock()

		request = FakeRequest()

		def create_request(*args, **kwargs):
			created_requests.append((args, kwargs))
			return request

		session.createRequest = create_request
		original_observer = session_module.CoapObserver
		session_module.CoapObserver = FakeObserver
		try:
			payload_callback = lambda *args: b"chunk"
			result = asyncio.run(session.query(
				path="update",
				payload_callback=payload_callback,
				payload_size=5,
			))
		finally:
			session_module.CoapObserver = original_observer

		self.assertIs(result, response)
		self.assertEqual(len(created_requests), 1)
		self.assertEqual(created_requests[0][0], ())
		self.assertIs(created_requests[0][1]["payload_callback"], payload_callback)
		self.assertEqual(created_requests[0][1]["payload_size"], 5)
		self.assertIsNotNone(created_requests[0][1]["response_callback"])
		request.send.assert_called_once_with()
		request.make_persistent.assert_called_once_with()

	def test_create_request_accepts_zero_length_payload_callback(self):
		session = object.__new__(session_module.CoapSession)
		original_request_class = session_module.CoapPDURequest
		payload_callback = lambda *args: b""

		class FakeRequest:
			def __init__(self, session, pdu_type, code):
				self.payload_callback_args = None

			def setOptions(self, **kwargs):
				pass

			def setTXPayloadCallback(self, *args):
				self.payload_callback_args = args

			def setResponseCallback(self, *args):
				pass

		session_module.CoapPDURequest = FakeRequest
		try:
			request = session.createRequest(
				path="update",
				payload_callback=payload_callback,
				payload_size=0,
			)
		finally:
			session_module.CoapPDURequest = original_request_class

		self.assertIs(request.payload_callback_args[0], payload_callback)
		self.assertEqual(request.payload_callback_args[1], 0)


class CoapPDUStreamingPayloadTest(unittest.TestCase):
	def test_missing_release_callback_registers_null_and_retains_data(self):
		pdu = object.__new__(pdu_module.CoapPDU)
		callback_data = object()
		pdu.session = types.SimpleNamespace(lcoap_session=object())
		pdu.lcoap_pdu = object()
		add_data_calls = []
		with patch.object(
			pdu_module,
			"coap_add_data_large_request_app",
			lambda *args: add_data_calls.append(args) or 1,
			create=True,
		):
			pdu.setTXPayloadCallback(lambda *args: b"", 0, payload_cb_data=callback_data)

		self.assertFalse(add_data_calls[0][3])
		self.assertIs(pdu.payload_callback_data, callback_data)


if __name__ == "__main__":
	unittest.main()
