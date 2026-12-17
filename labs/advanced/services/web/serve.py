"""Run the storefront (threaded, no debugger, no reloader). Answers with the same Server banner as the
production front end so monitoring dashboards group the two together."""
from werkzeug.serving import WSGIRequestHandler, run_simple

from app import app


class Handler(WSGIRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = ""

    def version_string(self) -> str:
        return "Apache/2.4.49 (Unix)"


if __name__ == "__main__":
    run_simple("0.0.0.0", 8000, app, threaded=True, use_debugger=False, use_reloader=False,
               request_handler=Handler)
