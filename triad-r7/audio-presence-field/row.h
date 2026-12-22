/* Input is eo_scan's current item, after both independent ownership proofs.
 * A single render item is enforced before this callback is reached. */
static int ap_sampled;
static void ap_measure_row(const struct eo_row *row, IMMDevice *ep) {
    if (!ep || row->owner != EO_BOARD || row->topology.status.step) {
        note("Presence SKIPPED: render item not topology-verified on this board");
    } else if (row->state != EO_NOTPRESENT || row->state_read.step) {
        note("Presence SKIPPED: original NOTPRESENT state not observed on this board row");
    } else {
        ap_report_presence(ep);
        ap_sampled = 1;
    }
}
