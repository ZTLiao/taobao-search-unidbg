package com.taobao.search.sign;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class SgextDiagnosticsTest {
    // Synthetic parser envelopes only: not native inputs, signing factors or production fixtures.
    private static String envelope(int count, byte[][] fields) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] header = new byte[31];
        header[0] = 0x24;
        header[1] = (byte) count;
        out.write(header, 0, header.length);
        int pos = 0;
        for (byte[] field : fields) {
            for (byte b : field) out.write(b ^ ((pos++ & 1) == 0 ? 0x23 : 0x31));
        }
        return Base64.getEncoder().encodeToString(out.toByteArray());
    }

    private static byte[] field(int type, int id, int length) {
        byte[] b = new byte[5 + length];
        b[0] = 0x1e; b[1] = 0x6e; b[2] = (byte) type; b[3] = (byte) id; b[4] = 0x7c;
        return b;
    }

    @Test
    void distinguishesHeaderCountFromRecognizedRecords() {
        Map<String, Object> report = SgextDiagnostics.inspect(envelope(19,
                new byte[][]{field(0x11, 8, 15), field(0x10, 3, 15), field(0x10, 5, 35)}));
        assertEquals(19, report.get("headerCount"));
        assertEquals(3, report.get("recognizedRecords"));
        assertEquals("MISSING_OBSERVED_ID00", report.get("status"));
        assertEquals(false, report.get("sourceVerified"));
    }

    @Test
    void conditionalId07IsNotRequiredForNineteenFieldSample() {
        byte[] a = field(0x10, 0, 11);
        a[5] = a[9] = 0x70;
        String encoded = envelope(19, new byte[][]{a, field(0x11, 8, 15), field(0x10, 3, 15)});
        assertEquals("ID07_NOT_OBSERVED_CONDITIONAL", SgextDiagnostics.inspect(encoded).get("status"));
        byte[] b = field(0x12, 7, 135);
        b[5] = 0x6e; b[6] = 0x7c;
        Map<String, Object> full = SgextDiagnostics.inspect(envelope(20, new byte[][]{b, a, field(0x11, 8, 15)}));
        assertEquals("OBSERVED_SHAPES_PRESENT", full.get("status"));
        assertEquals(false, full.get("sourceVerified"));
    }

    @Test
    void rejectsMalformedAndAmbiguousInputWithoutClaimingMissingFields() {
        assertEquals("MISSING_X_SGEXT", SgextDiagnostics.inspect(null).get("status"));
        assertEquals("INVALID_BASE64", SgextDiagnostics.inspect("!!!").get("status"));
        assertEquals("INVALID_BLOB", SgextDiagnostics.inspect("JA==").get("status"));
        assertEquals("INCONCLUSIVE_DECODE", SgextDiagnostics.inspect(envelope(19,
                new byte[][]{field(0x10, 0, 11)})).get("status"));
    }

    @Test
    void incompleteMarkerInsideValueDoesNotTruncateRecord() {
        byte[] a = field(0x10, 0, 11);
        a[5] = a[9] = 0x70;
        a[6] = 0x1e; a[7] = 0x6e; // Not followed by the required 7c marker.
        Map<String, Object> report = SgextDiagnostics.inspect(envelope(19,
                new byte[][]{a, field(0x11, 8, 15)}));
        assertEquals(true, report.get("id00ShapeMatches"));
    }

    @Test
    void healthSnapshotDoesNotCreateEngine() {
        Map<String, Object> status = new UnidbgMtopSigner().sgextStatus();
        assertEquals(false, status.get("engineCreated"));
        assertNull(status.get("lastOutput"));
        assertEquals(false, status.get("sourceVerified"));
    }

    @Test
    void stripsBareTerminalMarker() {
        String encoded = envelope(19, new byte[][]{field(0x11, 8, 15), field(0x10, 5, 4),
                new byte[]{0x1e, 0x6e}});
        java.util.List<?> records = (java.util.List<?>) SgextDiagnostics.inspect(encoded).get("records");
        assertEquals(4, ((Map<?, ?>) records.get(1)).get("length"));
    }

    @Test
    void existingBinarySamplesMatchOfflineMetadataWhenAvailable() throws Exception {
        java.nio.file.Path nineteen = java.nio.file.Paths.get("target/real-sgext-1.bin");
        java.nio.file.Path twenty = java.nio.file.Paths.get("target/real-sgext-3.bin");
        org.junit.jupiter.api.Assumptions.assumeTrue(java.nio.file.Files.isRegularFile(nineteen)
                && java.nio.file.Files.isRegularFile(twenty), "Local sample binaries are not committed");
        Map<String, Object> a = SgextDiagnostics.inspect(Base64.getEncoder()
                .encodeToString(java.nio.file.Files.readAllBytes(nineteen)));
        Map<String, Object> b = SgextDiagnostics.inspect(Base64.getEncoder()
                .encodeToString(java.nio.file.Files.readAllBytes(twenty)));
        assertEquals("ID07_NOT_OBSERVED_CONDITIONAL", a.get("status"));
        assertEquals("OBSERVED_SHAPES_PRESENT", b.get("status"));
        assertEquals(19, a.get("headerCount"));
        assertEquals(20, b.get("headerCount"));
        assertEquals(true, a.get("id00ShapeMatches"));
        assertEquals(true, b.get("id07ShapeMatches"));
        assertEquals(false, b.get("sourceVerified"));
    }
}
