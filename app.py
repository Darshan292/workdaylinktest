"""Minimal Workday OAuth test application.

This app deliberately does not load the real dashboard, Excel files, RaaS data,
or any existing project callbacks. It displays synthetic placeholder metrics
only after the Workday OAuth authorization-code exchange succeeds.
"""

import os
from pathlib import Path

from dotenv import load_dotenv
from dash import Dash, html
from werkzeug.serving import make_ssl_devcert

from workday_auth import register_workday_auth


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


# ---------------------------------------------------------------------
# Local HTTPS certificate for browser -> localhost during development.
# This certificate is NOT used to verify Python -> Workday TLS requests.
# ---------------------------------------------------------------------
CERT_FILE = BASE_DIR / "localhost.crt"
KEY_FILE = BASE_DIR / "localhost.key"

if not CERT_FILE.exists() or not KEY_FILE.exists():
    print("Generating a self-signed localhost development certificate...")
    make_ssl_devcert(str(BASE_DIR / "localhost"), host="localhost")

if not CERT_FILE.exists() or not KEY_FILE.exists():
    raise RuntimeError(
        "Could not create localhost.crt and localhost.key. "
        "Generate them with Werkzeug or provide the files beside app.py."
    )

SSL_CONTEXT = (str(CERT_FILE), str(KEY_FILE))


# ---------------------------------------------------------------------
# Minimal Dash dashboard with synthetic placeholder data.
# ---------------------------------------------------------------------
app = Dash(
    __name__,
    title="Workday OAuth Test Dashboard",
    update_title=None,
)
server = app.server

# Register auth before serving the Dash routes.
register_workday_auth(server)


@server.get("/health")
def health():
    return {"status": "ok", "app": "workday-oauth-test"}


@server.get("/logged-out")
def logged_out():
    return (
        "Dashboard session cleared. "
        '<a href="/">Sign in with Workday again</a>',
        200,
        {"Content-Type": "text/html; charset=utf-8"},
    )


PAGE_STYLE = {
    "fontFamily": "Arial, sans-serif",
    "backgroundColor": "#f4f6f9",
    "minHeight": "100vh",
    "padding": "32px",
    "color": "#172033",
}

CARD_STYLE = {
    "backgroundColor": "#ffffff",
    "border": "1px solid #e2e8f0",
    "borderRadius": "12px",
    "padding": "20px",
    "minWidth": "180px",
    "flex": "1",
    "boxShadow": "0 2px 8px rgba(15, 23, 42, 0.04)",
}

app.layout = html.Div(
    style=PAGE_STYLE,
    children=[
        html.Div(
            style={
                "maxWidth": "1100px",
                "margin": "0 auto",
            },
            children=[
                html.Div(
                    style={
                        "display": "flex",
                        "justifyContent": "space-between",
                        "alignItems": "center",
                        "gap": "16px",
                        "flexWrap": "wrap",
                    },
                    children=[
                        html.Div(
                            children=[
                                html.Div(
                                    "WORKDAY INTEGRATION",
                                    style={
                                        "fontSize": "12px",
                                        "fontWeight": "700",
                                        "letterSpacing": "1.5px",
                                        "color": "#64748b",
                                    },
                                ),
                                html.H1(
                                    "OAuth Test Dashboard",
                                    style={"margin": "8px 0 4px"},
                                ),
                                html.Div(
                                    "Synthetic data only — no RaaS calls are made.",
                                    style={"color": "#64748b"},
                                ),
                            ]
                        ),
                        html.Form(
                            action="/logout",
                            method="post",
                            children=[
                                html.Button(
                                    "Sign out of dashboard",
                                    type="submit",
                                    style={
                                        "padding": "10px 14px",
                                        "border": "1px solid #cbd5e1",
                                        "borderRadius": "8px",
                                        "background": "#ffffff",
                                        "cursor": "pointer",
                                    },
                                )
                            ],
                        ),
                    ],
                ),
                html.Div(
                    "Workday authorization code exchange completed. "
                    "The app received an access token and discarded it after "
                    "this sign-in test. No token is stored in the browser.",
                    style={
                        "marginTop": "24px",
                        "padding": "14px 16px",
                        "borderRadius": "10px",
                        "backgroundColor": "#ecfdf5",
                        "border": "1px solid #a7f3d0",
                        "color": "#065f46",
                    },
                ),
                html.Div(
                    style={
                        "display": "flex",
                        "gap": "16px",
                        "flexWrap": "wrap",
                        "marginTop": "22px",
                    },
                    children=[
                        html.Div(
                            [
                                html.Div("Integration events", style={"color": "#64748b"}),
                                html.H2("1,284", style={"marginBottom": "0"}),
                                html.Div("Placeholder metric", style={"fontSize": "12px", "color": "#94a3b8"}),
                            ],
                            style=CARD_STYLE,
                        ),
                        html.Div(
                            [
                                html.Div("Success rate", style={"color": "#64748b"}),
                                html.H2("98.6%", style={"marginBottom": "0"}),
                                html.Div("Placeholder metric", style={"fontSize": "12px", "color": "#94a3b8"}),
                            ],
                            style=CARD_STYLE,
                        ),
                        html.Div(
                            [
                                html.Div("Failed events", style={"color": "#64748b"}),
                                html.H2("12", style={"marginBottom": "0"}),
                                html.Div("Placeholder metric", style={"fontSize": "12px", "color": "#94a3b8"}),
                            ],
                            style=CARD_STYLE,
                        ),
                        html.Div(
                            [
                                html.Div("Pending events", style={"color": "#64748b"}),
                                html.H2("4", style={"marginBottom": "0"}),
                                html.Div("Placeholder metric", style={"fontSize": "12px", "color": "#94a3b8"}),
                            ],
                            style=CARD_STYLE,
                        ),
                    ],
                ),
                html.Div(
                    style={
                        "marginTop": "24px",
                        "backgroundColor": "#ffffff",
                        "border": "1px solid #e2e8f0",
                        "borderRadius": "12px",
                        "padding": "20px",
                    },
                    children=[
                        html.H3("Recent integration activity"),
                        html.Table(
                            style={"width": "100%", "borderCollapse": "collapse"},
                            children=[
                                html.Thead(
                                    html.Tr(
                                        [
                                            html.Th("Integration", style={"textAlign": "left", "padding": "10px"}),
                                            html.Th("Status", style={"textAlign": "left", "padding": "10px"}),
                                            html.Th("Last run", style={"textAlign": "left", "padding": "10px"}),
                                        ]
                                    )
                                ),
                                html.Tbody(
                                    [
                                        html.Tr([html.Td("Worker Sync", style={"padding": "10px"}), html.Td("Success", style={"padding": "10px", "color": "#047857"}), html.Td("Today, 09:30", style={"padding": "10px"})]),
                                        html.Tr([html.Td("Payroll Export", style={"padding": "10px"}), html.Td("Failed", style={"padding": "10px", "color": "#b91c1c"}), html.Td("Today, 09:12", style={"padding": "10px"})]),
                                        html.Tr([html.Td("Benefits Update", style={"padding": "10px"}), html.Td("Pending", style={"padding": "10px", "color": "#a16207"}), html.Td("Today, 08:55", style={"padding": "10px"})]),
                                    ]
                                ),
                            ],
                        ),
                    ],
                ),
                html.Div(
                    "TEST MODE • All figures and activity above are fictional placeholders.",
                    style={
                        "marginTop": "20px",
                        "fontSize": "12px",
                        "color": "#94a3b8",
                        "textAlign": "center",
                    },
                ),
            ],
        )
    ],
)


if __name__ == "__main__":
    port = int(os.getenv("APP_PORT", "8050"))
    print(f"Starting local test dashboard at https://localhost:{port}")
    print("A browser certificate warning is expected for a self-signed local certificate.")
    app.run(
        host="127.0.0.1",
        port=port,
        debug=False,
        use_reloader=False,
        ssl_context=SSL_CONTEXT,
    )
