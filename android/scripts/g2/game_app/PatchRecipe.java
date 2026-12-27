package dev.unchartedg2.game;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Writes patches only when every changed range matches the prepared guest executable. */
final class PatchRecipe {
    private PatchRecipe() {}

    static byte[] build(JSONObject json, File boot, int width, int height) {
        try (RandomAccessFile f = new RandomAccessFile(boot, "r")) {
            byte[] head = new byte[16];
            f.readFully(head);
            long imageSize = ByteBuffer.wrap(head, 8, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
            long imageAt = f.length() - imageSize;
            if (imageSize <= 0 || imageAt < head.length) return null;
            long base = Long.decode(json.getString("base"));
            JSONArray writes = json.getJSONArray("writes");
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            List<long[]> places = new ArrayList<>();
            List<byte[]> contents = new ArrayList<>();
            int total = 0;
            for (int i = 0; i < writes.length(); i++) {
                JSONObject w = writes.getJSONObject(i);
                if (w.optString("when").equals("below_1080p") && height >= 1080) continue;
                long offset = Long.decode(w.getString("address")) - base;
                int length = w.getInt("length");
                if (offset < 0 || length <= 0 || length > 4096 || offset > imageSize - length) return null;
                for (long[] range : places)
                    if (offset < range[0] + range[1] && range[0] < offset + length) return null;
                byte[] data = new byte[length];
                f.seek(imageAt + offset);
                f.readFully(data);
                if (!hex(sha.digest(data)).equals(w.getString("sha256"))) return null;
                JSONArray edits = w.optJSONArray("edits");
                for (int j = 0; edits != null && j < edits.length(); j++) {
                    JSONObject e = edits.getJSONObject(j);
                    byte[] b = unhex(e.getString("bytes"));
                    System.arraycopy(b, 0, data, e.getInt("offset"), b.length);
                }
                JSONArray fields = w.optJSONArray("fields");
                for (int j = 0; fields != null && j < fields.length(); j++) {
                    JSONObject fd = fields.getJSONObject(j);
                    String formula = fd.getString("value");
                    int value = formula.equals("W") ? width : formula.equals("H") ? height
                              : formula.equals("W/8") ? width / 8 : formula.equals("H/4") ? height / 4 : -1;
                    if (value < 0) return null;
                    int at = fd.getInt("offset"), bytes = fd.getInt("width");
                    for (int k = 0; k < bytes; k++) data[at + k] = (byte) (value >> (8 * k));
                }
                places.add(new long[] {offset, length});
                contents.add(data);
                total += length;
            }
            ByteBuffer out = ByteBuffer.allocate(24 + places.size() * 16 + total).order(ByteOrder.LITTLE_ENDIAN);
            out.put("BBPATCH2".getBytes("US-ASCII")).putLong(base).putLong(places.size());
            for (int i = 0; i < places.size(); i++)
                out.putLong(places.get(i)[0]).putLong(places.get(i)[1]).put(contents.get(i));
            return out.array();
        } catch (Exception e) {
            return null;
        }
    }

    /** Bachata S4 Plus 0.2.7 EldenRing.xml (01.00) and separately mapped 01.17.
     *  Both require a known SELF and the original bytes in the prepared image. */
    static final long GRASS_100 = 0x01f04054L, GRASS_117 = 0x01d11334L;
    private static final String SELF_100 = "1c47e284f20b449ecccf46f00f2dbf8501f922d802a72aa2768a92fa036a94ae";
    // Additional CUSA28863 Gr v1.0.0#68 SELF. Retain all original-byte checks.
    private static final String SELF_100_ALT = "1df09e98d929cfda3099289812d0c34e5316eef67b1520c5d9cf63af0c1757e8";
    private static final String SELF_117 = "04fcbad91f1f88c06cbf40121b6a76afd4c8246fe5457f033d1cae7d866bedd5";
    static String eldenFailure = "";
    static final List<String> ELDEN_RESOLUTIONS = List.of(
        "1920x1080", "1280x720", "960x540", "854x480", "640x360");

    static String eldenResolution(String saved) {
        return saved != null && ELDEN_RESOLUTIONS.contains(saved) ? saved : "1280x720";
    }

    static String eldenResolutionLabel(String size) {
        return size.substring(size.indexOf('x') + 1) + "p · " + size.replace('x', '×');
    }

    private static final class EldenWrite {
        final long address;
        final String original;
        final String replacement;

        EldenWrite(long address, String original, String replacement) {
            this.address = address;
            this.original = original;
            this.replacement = replacement;
        }
    }

    enum EldenEffect {
        DOF("elden_patch_no_dof", "Disable depth of field",
            new EldenWrite(0x01d05635, "410f95443758", "41c644375800")),
        BLOOM("elden_patch_no_bloom", "Disable ToneMap bloom",
            new EldenWrite(0x02e84fb6, "0f848c180000", "e98d18000090")),
        SSAO("elden_patch_no_ssao", "Disable screen-space ambient occlusion",
            new EldenWrite(0x01d05483, "803a000f9547fa", "c647fa000f1f00")),
        DECALS("elden_patch_no_decals", "Disable decals",
            new EldenWrite(0x01d05f39, "803c08000f9507", "c607000f1f4000")),
        DYNAMIC_SHADOWS("elden_patch_no_dynamic_shadows", "Disable dynamic mesh shadows",
            new EldenWrite(0x02e04eb8, "7425", "6690")),
        MESH_LOD("elden_patch_coarsest_lod", "Use coarsest available mesh LOD",
            new EldenWrite(0x02d04fe7, "7717ffc9", "6690ffc9"),
            new EldenWrite(0x02d4c90d, "7717ffc9", "6690ffc9"),
            new EldenWrite(0x02d1afbc, "7711ffc9", "6690ffc9")),
        GRASS_LIMIT("elden_patch_grass_limit", "Limit grass instances to 2048",
            new EldenWrite(GRASS_100, "e8979b1601", "b800080000"));

        final String preference;
        final String label;
        private final List<EldenWrite> writes;

        EldenEffect(String preference, String label, EldenWrite... writes) {
            this.preference = preference;
            this.label = label;
            this.writes = List.of(writes);
        }
    }

    // 01.17 only. Bytes from GoldHEN_Cheat_Repository (Pharaoh2k, Rizla, Fullcodes); each
    // write is applied only if the game's original bytes match.
    enum EldenCheat {
        NO_DEATH("er_cheat_no_death", "Бессмертие",
            new EldenWrite(0x0123ccf2L, "75e1", "74e1")),
        RUNES("er_cheat_runes", "Бесконечные руны",
            new EldenWrite(0x01668959L, "4129c8", "31c990")),
        MATERIALS("er_cheat_materials", "Крафт и улучшение без материалов",
            new EldenWrite(0x0166982cL, "440f4fe0", "90909090"),
            new EldenWrite(0x016a6760L, "443b430c", "4c39c390")),
        STEALTH("er_cheat_stealth", "Скрытность",
            new EldenWrite(0x010ecf45L, "80bfba00000000", "80bfba00000001")),
        STAMINA("er_cheat_stamina", "Бесконечная выносливость (эксперим.)",
            new EldenWrite(0x038efc60L, "00000000000000000000000000000000000000000000000000", "4983fb007507418b856801000041898564010000e9060b95fd"),
            new EldenWrite(0x01240778L, "41898564010000", "e9e3f46a029090")),
        FP("er_cheat_fp", "Бесконечный FP (эксперим.)",
            new EldenWrite(0x038efc80L, "00000000000000000000000000000000000000000000000000", "4983fb007507418b855c01000041898558010000e9b50695fd"),
            new EldenWrite(0x01240347L, "41898558010000", "e934f96a029090")),
        ONE_HIT("er_cheat_one_hit", "Убийство с одного удара (эксперим.)",
            new EldenWrite(0x038efb00L, "00000000000000000000000000000000000000000000000000", "498b8790010000488b0048a36000e00300000000e9bfa11cfe"),
            new EldenWrite(0x01ab9cceL, "498b8790010000488b00", "e92d5ee3019090909090"),
            new EldenWrite(0x038efb20L, "000000000000000000000000000000000000000000000000", "488b809001000053488b1848891d3e0551005be9b53dc4fd"),
            new EldenWrite(0x015338e6L, "488b8090010000", "e935c23b029090"),
            new EldenWrite(0x038efb40L, "00000000000000000000000000000000000000000000", "48a38000e0030000000080b8b017000000e9bea7a2fd"),
            new EldenWrite(0x0131a30dL, "80b8b017000000", "e92e585d029090"),
            new EldenWrite(0x038efb60L, "00000000000000000000000000000000000000", "80b9b01700000048890d22055100e97faea2fd"),
            new EldenWrite(0x0131a9ebL, "80b9b017000000", "e970515d029090"),
            new EldenWrite(0x038efb80L, "00000000000000000000000000000000000000000000", "8a83f808000051418b0e890d1005510059e9036360ff"),
            new EldenWrite(0x02ef5e93L, "8a83f8080000", "e9e89c9f0090"),
            new EldenWrite(0x038efba0L, "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "483b3db9045100741d483b3dc004510074244883fa00742e66833d4000000000742431f6eb2066833d3a0000000074168bb74c01000066833d320000000074068bb74c01000089b748010000e97fce94fd"),
            new EldenWrite(0x0123ca6aL, "89b748010000", "e931316b0290"),
            new EldenWrite(0x038efd20L, "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "5048a18000e003000000004939c6741a48a19000e003000000004939c67416a176fd8e0300000000eb16a17afd8e0300000000eb0ba17efd8e0300000000eb0041898608180000c4c17a59860818000058e9d13892fd0000803f0000803f0000803f"),
            new EldenWrite(0x0121363eL, "c4c17a598608180000", "e9ddc66d0290909090"),
            new EldenWrite(0x038efe00L, "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "48833db802510000746351488b0dae02510080390159755583bd04fcffff007f14d98504fcffffd8354d000000d99d04fcffffeb38d98500fcffffd80d41000000d99d00fcffffd98508fcffffd80d2f000000d99d08fcffffd98504fcffffd80d19000000d99d04fcffffeb00c5f8108d00fcffffe97fe8f3fe0000803f0000803f0000803f"),
            new EldenWrite(0x0282e6f1L, "c5f8108d00fcffff", "e90a170c01909090"),
            new EldenWrite(0x038efe90L, "00000000000000000000000000000000000000000000000000000000000000", "c683d20100000150488d83d201000048a3c000e0030000000058e9bc4791fd"),
            new EldenWrite(0x01204664L, "80b8d101000000", "e927b86e029090"),
            new EldenWrite(0x038efc00L, "00000000", "01000000"));

        final String preference, label;
        final List<EldenWrite> writes;
        EldenCheat(String preference, String label, EldenWrite... writes) {
            this.preference = preference;
            this.label = label;
            this.writes = List.of(writes);
        }
    }
    static Set<EldenCheat> cheats = java.util.EnumSet.noneOf(EldenCheat.class);

    private static EldenWrite update117(EldenWrite w) {
        final long address;
        switch ((int) w.address) {
            case 0x01d05635: address = 0x01b0aab5; break; // DOF
            case 0x02e84fb6: address = 0x02c90706; break; // bloom
            case 0x01d05483: address = 0x01b0a903; break; // SSAO
            case 0x01d05f39: address = 0x01b0b3b9; break; // decals
            case 0x02e04eb8:
                // Inverted conditional in 1.17. Take the zero-result epilogue.
                return new EldenWrite(0x02c1010a, "0f85d0030000", "e9d103000090");
            case 0x02d04fe7: address = 0x02b11347; break;
            case 0x02d4c90d: address = 0x02b5906d; break;
            case 0x02d1afbc: address = 0x02b277ac; break;
            case (int) GRASS_100: return new EldenWrite(GRASS_117, "e8370e1601", w.replacement);
            default: throw new IllegalArgumentException("Unmapped 01.17 patch");
        }
        return new EldenWrite(address, w.original, w.replacement);
    }

    static byte[] eldenRing(File executable, File boot, int width, int height, boolean fps60,
                            Set<EldenEffect> effects, List<String> included) {
        eldenFailure = "Invalid prepared guest image";
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            try (java.io.InputStream input = new java.io.FileInputStream(executable)) {
                byte[] chunk = new byte[65536];
                for (int n; (n = input.read(chunk)) != -1;) sha.update(chunk, 0, n);
            }
            String actualHash = hex(sha.digest());
            if (!SELF_100.equals(actualHash) && !SELF_100_ALT.equals(actualHash) && !SELF_117.equals(actualHash)) {
                eldenFailure = "Unknown Elden Ring executable SHA-256: " + actualHash;
                return null;
            }
            return preparedElden(SELF_117.equals(actualHash), boot, width, height, fps60, effects, included);
        } catch (Exception e) { eldenFailure = e.toString(); return null; }
    }

    private static byte[] preparedElden(boolean update, File boot, int width, int height, boolean fps60,
                                        Set<EldenEffect> effects, List<String> included) {
        final String version = update ? "Gr 1.17.0" : "Gr 1.0.0";
        eldenFailure = "Invalid prepared image " + version;
        final boolean patchResolution = width != 1920 || height != 1080;
        if (!ELDEN_RESOLUTIONS.contains(width + "x" + height)) {
            eldenFailure = "Unsupported Elden Ring render size: " + width + "x" + height;
            return null;
        }
        if (!patchResolution && !fps60 && effects.isEmpty() && cheats.isEmpty()) return new byte[24];
        try {
            final long base = 0x400000L;
            List<long[]> places = new ArrayList<>();
            List<byte[]> contents = new ArrayList<>();
            List<EldenWrite> writes = new ArrayList<>();
            if (patchResolution) {
                writes.add(new EldenWrite(update ? 0x03e57cbc : 0x04258d4c, "8007000038040000",
                    eldenDimension(width) + eldenDimension(height)));
                writes.add(new EldenWrite(update ? 0x01e2d5f7 : 0x02014667, "7514", "eb14"));
            }
            if (fps60 && update) {
                // Mode 5 selects the 1/60 s entry. Keep the compare, replace
                // the clamp with a constant and a four-byte NOP.
                writes.add(new EldenWrite(0x01ef0163, "4183fe0cb80c000000410f42c6",
                    "4183fe0cb8050000000f1f4000"));
            } else if (fps60) {
                writes.add(new EldenWrite(0x02021e32, "4183ff08b80800000048", "48b90900000009000000"));
                writes.add(new EldenWrite(0x02021e3c, "b909000000", "b805000000"));
                writes.add(new EldenWrite(0x02021e41, "0900", "eb06"));
            }
            for (EldenEffect effect : EldenEffect.values()) {
                if (effects.contains(effect)) {
                    for (EldenWrite w : effect.writes) writes.add(update ? update117(w) : w);
                }
            }
            if (update) {
                for (EldenCheat cheat : cheats) writes.addAll(cheat.writes);
            }
            try (RandomAccessFile f = new RandomAccessFile(boot, "r")) {
                byte[] head = new byte[16]; f.readFully(head);
                long imageSize = ByteBuffer.wrap(head, 8, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
                long imageAt = f.length() - imageSize;
                if (imageSize <= 0 || imageAt < 16) return null;
                for (EldenWrite write : writes) {
                    long offset = write.address - base;
                    byte[] bytes = unhex(write.replacement);
                    if (offset < 0 || offset > imageSize - bytes.length) return null;
                    byte[] original = new byte[bytes.length];
                    f.seek(imageAt + offset);
                    f.readFully(original);
                    if (!hex(original).equals(write.original)) {
                        eldenFailure = String.format(Locale.ROOT,
                            "Unexpected bytes in the prepared %s executable at 0x%x", version, write.address);
                        return null;
                    }
                    for (long[] range : places) {
                        if (offset < range[0] + range[1] && range[0] < offset + bytes.length) {
                            return null;
                        }
                    }
                    places.add(new long[]{offset, bytes.length});
                    contents.add(bytes);
                }
            }
            int total = 24;
            for (byte[] b : contents) total += 16 + b.length;
            ByteBuffer out = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN);
            out.put("BBPATCH2".getBytes("US-ASCII")).putLong(base).putLong(places.size());
            for (int i=0; i<places.size(); i++)
                out.putLong(places.get(i)[0]).putLong(places.get(i)[1]).put(contents.get(i));
            included.add("Elden Ring " + version);
            if (patchResolution) included.add(width == 1280 ? "720p (Bachata Plus)" : width + "x" + height);
            if (fps60) included.add("60 FPS");
            for (EldenEffect effect : EldenEffect.values()) {
                if (effects.contains(effect)) included.add(effect.label);
            }
            return out.array();
        } catch (Exception e) { eldenFailure = e.toString(); return null; }
    }

    private static String eldenDimension(int value) {
        return hex(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array());
    }

    static String hex(byte[] bytes) {
        StringBuilder s = new StringBuilder();
        for (byte b : bytes) s.append(String.format(Locale.ROOT, "%02x", b));
        return s.toString();
    }

    static byte[] unhex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }

    static byte[] spiderMan(JSONObject catalog, File boot, int width, int height,
                            Predicate<String> enabled, List<String> skipped,
                            List<String> included) throws JSONException {
        String base = catalog.getString("base");
        JSONArray patches = catalog.getJSONArray("patches");
        JSONArray writes = new JSONArray();
        List<String> labels = new ArrayList<>();
        boolean resolutionMatched = false;
        for (int i = 0; i < patches.length(); i++) {
            JSONObject patch = patches.getJSONObject(i);
            String id = patch.getString("id");
            boolean isResolution = patch.has("height");
            if (isResolution ? patch.getInt("height") != height : !enabled.test(id)) continue;
            JSONArray group = patch.getJSONArray("writes");
            if (build(new JSONObject().put("base", base).put("writes", group), boot, width, height) == null) {
                skipped.add(patch.getString("label"));
                continue;
            }
            for (int j = 0; j < group.length(); j++) writes.put(group.getJSONObject(j));
            labels.add(patch.getString("label"));
            if (isResolution) resolutionMatched = true;
        }
        if (!resolutionMatched) return null;
        byte[] result = build(new JSONObject().put("base", base).put("writes", writes), boot, width, height);
        if (result != null) included.addAll(labels);
        return result;
    }
}
