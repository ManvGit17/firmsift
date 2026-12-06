"""Components -> a CycloneDX 1.6 JSON SBOM, validated against the official schema.

Built with cyclonedx-python-lib (OWASP). 1.6 rather than 1.7 because it is what Grype,
Trivy and Dependency-Track read today (ADR 0005). Per component the SBOM carries the
CPE, the PURL, FirmSift's confidence as native ``evidence.identity`` (field ``version``,
with one method per piece of evidence), the files as ``evidence.occurrences``, and
FirmSift details as ``firmsift:*`` properties.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from cyclonedx.model import HashAlgorithm, HashType, Property
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component as CdxComponent
from cyclonedx.model.component import ComponentType
from cyclonedx.model.component_evidence import (
    AnalysisTechnique,
    ComponentEvidence,
    Identity,
    IdentityField,
    Method,
    Occurrence,
)
from cyclonedx.output.json import JsonV1Dot6
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL

from firmsift import __version__
from firmsift.schemas import Component

SPEC_VERSION = "1.6"
MEDIA_TYPE = "application/vnd.cyclonedx+json; version=1.6"
MAX_OCCURRENCES = 1000
# A fixed namespace so the same image + FirmSift version + components give the same serial.
_SERIAL_NS = uuid.UUID("5e3f1d2a-8c4b-4f6e-9a7d-2b1c0e9f8a71")

_TYPES = {
    "application": ComponentType.APPLICATION,
    "library": ComponentType.LIBRARY,
    "operating-system": ComponentType.OPERATING_SYSTEM,
    "device-driver": ComponentType.DEVICE_DRIVER,
}
_TECHNIQUES = {
    "manifest-analysis": AnalysisTechnique.MANIFEST_ANALYSIS,
    "binary-analysis": AnalysisTechnique.BINARY_ANALYSIS,
    "filename": AnalysisTechnique.FILENAME,
    "other": AnalysisTechnique.OTHER,
}


class SbomValidationError(ValueError):
    pass


def _dec(value: float) -> Decimal:
    return Decimal(str(round(value, 2)))


def _component(comp: Component) -> CdxComponent:
    props = [Property(name="firmsift:confidence", value=f"{comp.confidence:.2f}")]
    props.append(Property(name="firmsift:version-kind", value=comp.version_kind.value))
    props.append(Property(name="firmsift:cpe-source", value=comp.cpe_source.value))
    props += [Property(name="firmsift:package", value=p) for p in comp.packages]
    props += [Property(name=k, value=v) for k, v in sorted(comp.properties.items())]
    identity = Identity(
        field=IdentityField.VERSION,
        confidence=_dec(comp.confidence),
        concluded_value=comp.version,
        methods=[
            Method(technique=_TECHNIQUES[m.technique], confidence=_dec(m.confidence), value=m.value)
            for m in comp.methods
        ]
        or None,
    )
    # The library orders occurrences by bom-ref first, and makes up a random one when none is
    # given; numbered refs keep the document identical between runs, in file order.
    occurrences = [
        Occurrence(bom_ref=f"{comp.bom_ref}#file-{i:04d}", location=f"/{f}")
        for i, f in enumerate(comp.files[:MAX_OCCURRENCES])
    ]
    return CdxComponent(
        name=comp.name,
        version=comp.version,
        type=_TYPES[comp.type],
        bom_ref=comp.bom_ref,
        cpe=comp.cpe,
        purl=PackageURL.from_string(comp.purl) if comp.purl else None,
        properties=props,
        evidence=ComponentEvidence(identity=[identity], occurrences=occurrences or None),
    )


def build_bom(
    *,
    image_name: str,
    image_sha256: str,
    image_version: str | None,
    components: list[Component],
    summary: dict[str, Any],
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """The SBOM as a JSON-ready dict. Raises :class:`SbomValidationError` if it is invalid."""
    image = CdxComponent(
        name=image_name,
        version=image_version,
        type=ComponentType.FIRMWARE,
        bom_ref="firmware-image",
        hashes=[HashType(alg=HashAlgorithm.SHA_256, content=image_sha256)],
    )
    seed = image_sha256 + __version__ + "".join(sorted(c.bom_ref for c in components))
    bom = Bom(
        serial_number=uuid.uuid5(_SERIAL_NS, seed),
        metadata=BomMetaData(
            component=image,
            timestamp=timestamp or datetime.now(UTC),
            properties=[
                Property(name="firmsift:version", value=__version__),
                Property(name="firmsift:components", value=str(summary.get("components", 0))),
                Property(name="firmsift:unmapped", value=str(summary.get("unmapped", 0))),
            ]
            + [
                Property(name="firmsift:coverage-gap", value=gap)
                for gap in summary.get("coverage_gaps", [])
            ],
        ),
        components=[_component(c) for c in components],
    )
    # A flat graph: the image contains every component (package dependencies are not modelled).
    bom.register_dependency(image, list(bom.components))
    bom.metadata.tools.components.add(
        CdxComponent(name="firmsift", version=__version__, type=ComponentType.APPLICATION)
    )
    text = JsonV1Dot6(bom).output_as_string()
    validate(text)
    document: dict[str, Any] = json.loads(text)
    return document


def validate(text: str) -> None:
    """Strict JSON-schema validation of a CycloneDX 1.6 document."""
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    if error is not None:
        raise SbomValidationError(f"CycloneDX {SPEC_VERSION} validation failed: {error}")
