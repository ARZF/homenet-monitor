import { Link } from "react-router-dom";

import { useDocumentTitle } from "../api/hooks";
import { PageHead } from "../components/DataState";

export function NotFoundPage() {
  useDocumentTitle("Page not found");
  return (
    <div className="flex flex-col gap-6">
      <PageHead
        title="Page not found"
        lede="That route does not exist in HomeNet Monitor."
      />
      <p className="text-sm text-ink-2">
        <Link to="/" className="link">
          Go to the dashboard
        </Link>
      </p>
    </div>
  );
}
