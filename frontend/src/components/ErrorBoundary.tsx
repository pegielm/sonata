import { Component, type ReactNode } from "react";
import { Icon } from "./icons";
import { Button } from "./ui/Primitives";

/** Catches render/update crashes (incl. "Maximum update depth") so one broken view can't freeze the whole
 * app, and shows the error + a recover button. */
export class ErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error) {
    // eslint-disable-next-line no-console
    console.error("[ErrorBoundary]", error);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="dlg-crash" role="alert">
          <div className="dlg-crash-head">
            <Icon name="warning" size={16} />
            <div>
              <h2 className="dlg-crash-title">This view crashed</h2>
              <p className="dlg-crash-text">The rest of the app still works. Dismiss to try the view again.</p>
            </div>
            <Button onClick={() => this.setState({ error: null })}>Dismiss</Button>
          </div>
          <pre className="dlg-crash-trace">
            {this.state.error.message}
            {"\n\n"}
            {this.state.error.stack}
          </pre>
        </div>
      );
    }
    return this.props.children;
  }
}
