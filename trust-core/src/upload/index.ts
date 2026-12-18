export { evaluateCaptureForUpload, type CaptureGateReason, type CaptureGateResult } from "./capture-gate.js";

export { isParentUnstamped } from "./capture-timestamp.js";

export {
  applyLocationOption,
  extractAssertionCoordinates,
  extractContainerCoordinates,
  extractGpsCoordinates,
  hasGpsInExif,
  parentAssertionsCarryGps,
  selectLocationLabelCoordinates,
  selectRedactParentAssertionLabels,
  selectVideoLocation,
  type ExifGpsShape,
  type GpsCoordinates,
  type VideoLocationPlan,
} from "./gps.js";

export {
  orientationAction,
  stage2DigitalSourceType,
  type DigitalSourceTypeUri,
  type OrientationAction,
  type OrientationParameters,
} from "./actions.js";

export { EXIF_TAG_SUPPLEMENT, registerExifTags, type ExifTagTable, type ExifTagType } from "./exif-tags.js";

export { diffRemovedMetadata, inventoryJpegMetadata, type JpegMetadataInventory } from "./metadata-inventory.js";
