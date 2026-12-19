const reportType = document.getElementById("reportType");
const reportValue = document.getElementById("reportValue");
const certificateUploadBox = document.getElementById("certificateUploadBox");
const certificateReportImage = document.getElementById("certificateReportImage");
const certificateReportPreview = document.getElementById("certificateReportPreview");
const certificateReportPreviewImage = document.getElementById("certificateReportPreviewImage");
const certificateReportFileName = document.getElementById("certificateReportFileName");
const certificateReportImageMessage = document.getElementById("certificateReportImageMessage");
let certificateReportPreviewUrl = "";

function clearCertificateReportPreview() {
  if (certificateReportPreviewUrl) URL.revokeObjectURL(certificateReportPreviewUrl);
  certificateReportPreviewUrl = "";
  certificateReportPreviewImage.removeAttribute("src");
  certificateReportFileName.textContent = "";
  certificateReportPreview.classList.add("hidden");
}

function updateCertificateUploadVisibility() {
  const isCertificate = reportType.value === "certificate";
  certificateUploadBox.classList.toggle("hidden", !isCertificate);
  if (!isCertificate) {
    certificateReportImage.value = "";
    clearCertificateReportPreview();
    certificateReportImageMessage.textContent = "";
  }
  reportValue.required = !isCertificate || !certificateReportImage.files.length;
}

reportType.addEventListener("change", updateCertificateUploadVisibility);
updateCertificateUploadVisibility();

certificateReportImage.addEventListener("change", () => {
  clearCertificateReportPreview();
  certificateReportImageMessage.textContent = "";
  const file = certificateReportImage.files && certificateReportImage.files[0];
  if (!file) return;

  const allowedTypes = ["image/jpeg", "image/png", "image/webp"];
  if (file.type && !allowedTypes.includes(file.type)) {
    certificateReportImageMessage.textContent = "Choose a JPG, PNG, or WebP image.";
    certificateReportImage.value = "";
    updateCertificateUploadVisibility();
    return;
  }
  if (file.size > 8 * 1024 * 1024) {
    certificateReportImageMessage.textContent = "The image must be 8 MB or smaller.";
    certificateReportImage.value = "";
    updateCertificateUploadVisibility();
    return;
  }

  updateCertificateUploadVisibility();
  certificateReportPreviewUrl = URL.createObjectURL(file);
  certificateReportPreviewImage.src = certificateReportPreviewUrl;
  certificateReportFileName.textContent = file.name;
  certificateReportPreview.classList.remove("hidden");
});

document.getElementById("removeCertificateReportImage").addEventListener("click", () => {
  certificateReportImage.value = "";
  certificateReportImageMessage.textContent = "";
  clearCertificateReportPreview();
  updateCertificateUploadVisibility();
});
