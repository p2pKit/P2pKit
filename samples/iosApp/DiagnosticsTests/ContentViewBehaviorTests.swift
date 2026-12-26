import XCTest
@testable import P2pKitSample

final class ContentViewBehaviorTests: XCTestCase {
    func testSecurityPostureWarningMentionsDevelopmentModeAndPinnedOnly() {
        let warning = ContentView.securityPostureWarning
        XCTAssertTrue(warning.contains("DEVELOPMENT MODE"))
        XCTAssertTrue(warning.contains("accepting any authenticated peer"))
        XCTAssertTrue(warning.contains("PinnedOnly"))
    }

    func testTransferCaptionShowsInboxPathOnlyWhenReceiveCompleted() {
        let completedReceive = ContentView.formatTransferCaption(
            stateLabel: "Completed",
            bytes: 65_536,
            totalBytes: 65_536,
            direction: .receive,
            detail: "uita-accept.bin"
        )
        XCTAssertEqual(
            completedReceive,
            "Completed — 64 KB / 64 KB — Documents/P2pKitInbox/uita-accept.bin"
        )

        for nonCompleted in ["Offered", "Accepted", "Sending (50%)", "Cancelled", "Rejected", "Failed: io"] {
            let caption = ContentView.formatTransferCaption(
                stateLabel: nonCompleted,
                bytes: 16_384,
                totalBytes: 65_536,
                direction: .receive,
                detail: "uita-cancel.bin"
            )
            XCTAssertFalse(
                caption.contains("Documents/P2pKitInbox"),
                "non-completed receive (\(nonCompleted)) must not show inbox path: \(caption)"
            )
        }

        let completedSend = ContentView.formatTransferCaption(
            stateLabel: "Completed",
            bytes: 65_536,
            totalBytes: 65_536,
            direction: .send,
            detail: "uita-accept.bin"
        )
        XCTAssertFalse(completedSend.contains("Documents/P2pKitInbox"))
    }

    func testReconcilePeerDisplayNameReplacesSyntheticManualNameOnly() {
        let resolved = [
            "peer-1": "UitaLivePeer",
            "peer-2": "manual:127.0.0.1:4444",
            "peer-3": ""
        ]
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "manual:127.0.0.1:12345",
                peerId: "peer-1",
                resolvedNames: resolved
            ),
            "UitaLivePeer"
        )
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "BonjourPeer",
                peerId: "peer-1",
                resolvedNames: resolved
            ),
            "BonjourPeer"
        )
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "manual:127.0.0.1:4444",
                peerId: "peer-2",
                resolvedNames: resolved
            ),
            "manual:127.0.0.1:4444"
        )
        XCTAssertEqual(
            ContentView.reconcilePeerDisplayName(
                peerName: "manual:127.0.0.1:5555",
                peerId: "peer-3",
                resolvedNames: resolved
            ),
            "manual:127.0.0.1:5555"
        )
    }

    @MainActor
    func testRunLifecycleCollectionRolesCoverLivePeersSessionsAndSessionState() {
        XCTAssertEqual(SampleRunLifecycle.Run.CollectionRole.peers.label, "peers")
        XCTAssertEqual(SampleRunLifecycle.Run.CollectionRole.sessions.label, "sessions")
        XCTAssertEqual(
            SampleRunLifecycle.Run.CollectionRole.sessionState(sessionId: "s-1").label,
            "session state"
        )
    }

    func testSettledFeatureStateClassificationMatchesSdkFeatureStates() {
        for settled in ["Idle", "Failed", "PermissionRequired", "Unsupported"] {
            XCTAssertTrue(ContentView.isSettledFeatureStateName(settled), "\(settled) should be settled")
        }
        for unsettled in ["Active", "Starting", "Stopping", "Unknown"] {
            XCTAssertFalse(ContentView.isSettledFeatureStateName(unsettled), "\(unsettled) should not be settled")
        }
    }

    @MainActor
    func testRestoreForegroundFeaturesWaitsForBackgroundStopToSettleBeforeRestarting() async {
        var advertisingStates = ["Stopping", "Idle"]
        var discoveryStates = ["Stopping", "Idle"]
        var sleepCalls = 0
        var events: [String] = []

        let outcome = await ContentView.restoreForegroundFeatures(
            isCurrent: { true },
            advertisingStateName: { advertisingStates.count > 1 ? advertisingStates.removeFirst() : advertisingStates[0] },
            discoveryStateName: { discoveryStates.count > 1 ? discoveryStates.removeFirst() : discoveryStates[0] },
            startAdvertising: { events.append("startAdvertising") },
            startDiscovery: { events.append("startDiscovery") },
            sleep: { sleepCalls += 1 },
            maxSettlePolls: 5
        )

        XCTAssertTrue(outcome.advertisingRestored)
        XCTAssertNil(outcome.advertisingError)
        XCTAssertTrue(outcome.discoveryRestored)
        XCTAssertNil(outcome.discoveryError)
        XCTAssertEqual(sleepCalls, 2)
        XCTAssertEqual(events, ["startAdvertising", "startDiscovery"])
    }

    @MainActor
    func testRestoreForegroundFeaturesStopsImmediatelyWhenInvalidatedBeforeDiscovery() async {
        var stillCurrent = true
        var events: [String] = []

        let outcome = await ContentView.restoreForegroundFeatures(
            isCurrent: { stillCurrent },
            advertisingStateName: { "Idle" },
            discoveryStateName: { "Idle" },
            startAdvertising: {
                events.append("startAdvertising")
                stillCurrent = false
            },
            startDiscovery: {
                events.append("startDiscovery")
            },
            sleep: {},
            maxSettlePolls: 5
        )

        XCTAssertTrue(outcome.advertisingRestored)
        XCTAssertFalse(outcome.discoveryRestored)
        XCTAssertEqual(events, ["startAdvertising"])
    }

    func testInFlightOfferDecisionBlocksResurrectionUntilDecisionCompletes() {
        let first = TransferKey(sessionId: "sess-1", transferId: "tx-1")
        let second = TransferKey(sessionId: "sess-1", transferId: "tx-2")
        let otherSessionSameTransfer = TransferKey(sessionId: "sess-2", transferId: "tx-1")

        XCTAssertFalse(SessionTransferEntries.shouldAdmitOffer(
            first,
            inFlightDecisions: [first],
            activeTransferKeys: []
        ))
        XCTAssertTrue(SessionTransferEntries.shouldAdmitOffer(
            second,
            inFlightDecisions: [first],
            activeTransferKeys: []
        ))
        XCTAssertTrue(SessionTransferEntries.shouldAdmitOffer(
            otherSessionSameTransfer,
            inFlightDecisions: [first],
            activeTransferKeys: []
        ))
        XCTAssertFalse(SessionTransferEntries.shouldAdmitOffer(
            first,
            inFlightDecisions: [],
            activeTransferKeys: [first]
        ))
        XCTAssertTrue(SessionTransferEntries.shouldAdmitOffer(
            first,
            inFlightDecisions: [],
            activeTransferKeys: []
        ))
    }

    @MainActor
    func testRestoreForegroundFeaturesSkipsAlreadyActiveFeatureWithoutBackgroundStop() async {
        var events: [String] = []
        var sleepCalls = 0
        let outcome = await ContentView.restoreForegroundFeatures(
            isCurrent: { true },
            advertisingStateName: { "Active" },
            discoveryStateName: { "Failed" },
            startAdvertising: { events.append("startAdvertising") },
            startDiscovery: { events.append("startDiscovery") },
            waitForBackgroundStop: false,
            sleep: { sleepCalls += 1 },
            maxSettlePolls: 5
        )
        XCTAssertEqual(sleepCalls, 0)
        XCTAssertEqual(events, ["startDiscovery"])
        XCTAssertFalse(outcome.advertisingRestored)
        XCTAssertNil(outcome.advertisingError)
        XCTAssertTrue(outcome.discoveryRestored)
        XCTAssertNil(outcome.discoveryError)
    }
}
