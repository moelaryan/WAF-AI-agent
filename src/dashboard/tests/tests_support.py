"""Shared test fixtures for the dashboard tests."""

from datetime import datetime, timezone

from waf.iac import IacResource, IacResult, IacReview


def sample_iac_review(review_id: str) -> IacReview:
    return IacReview(
        review_id=review_id, name="demo", baseline="Azure.Default", created_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc), files=["main.bicep"], entry_points=["main.bicep"],
        sources={"main.bicep": "param a string"}, passed=5,
        resources=[IacResource(type="Microsoft.Storage/storageAccounts", name="st1", template="main.bicep")],
        failures=[IacResult(rule="Azure.Storage.MinTLS", pillar="Security", severity="High", synopsis="Use TLS 1.2.",
                            resource_type="Microsoft.Storage/storageAccounts", resource_name="st1", template="main.bicep")],
    )
