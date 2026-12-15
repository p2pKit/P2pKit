import XCTest

final class ContentViewPresentationUITests: XCTestCase {
    private var dismissedKeyboardIntroduction = false

    @MainActor
    func testRenderedPortRoundTripsThroughManualInputInEnglishLocale() throws {
        try checkRenderedPort(locale: "en_US")
    }

    @MainActor
    func testRenderedPortRoundTripsThroughManualInputInGermanLocale() throws {
        try checkRenderedPort(locale: "de_DE")
    }

    @MainActor
    func testFirstIncomingOfferRequiresConsentWithoutTransferHistory() {
        withRunningSample(arguments: ["--p2pkit-ui-test-pending-offer"]) { app in
            let incoming = app.staticTexts["Incoming file offers"]
            let transfers = app.staticTexts["File transfers (0)"]
            let accept = app.buttons["Accept"]
            let reject = app.buttons["Reject"]
            let inject = app.buttons["ui-consent-fixture-inject"]
            let empty = app.buttons["ui-consent-fixture-empty"]
            let decisions = app.staticTexts["ui-consent-fixture-decisions"]
            XCTAssertTrue(decisions.waitForExistence(timeout: 5))
            XCTAssertEqual(decisions.label, "accept=0 reject=0")
            XCTAssertFalse(incoming.exists)
            XCTAssertFalse(transfers.exists)
            XCTAssertFalse(accept.exists)
            XCTAssertFalse(reject.exists)

            reveal(inject, in: app, towardBottom: true)
            let enabled = XCTNSPredicateExpectation(predicate: NSPredicate(format: "enabled == true"), object: inject)
            XCTAssertEqual(XCTWaiter.wait(for: [enabled], timeout: 5), .completed)
            inject.tap()
            XCTAssertTrue(incoming.waitForExistence(timeout: 5))
            XCTAssertFalse(app.staticTexts["ui-consent-fixture-error"].exists)
            XCTAssertTrue(transfers.exists, "The first offer must not require a transfer-history row")
            reveal(accept, in: app, towardBottom: true)
            XCTAssertTrue(accept.isHittable)
            XCTAssertTrue(reject.isHittable)
            XCTAssertTrue(app.staticTexts.matching(NSPredicate(format: "label ENDSWITH %@", "— waiting for consent"))
                .firstMatch.exists)
            XCTAssertEqual(decisions.label, "accept=0 reject=0", "Rendering must not call either consent operation")
            let screenshot = XCTAttachment(screenshot: app.screenshot())
            screenshot.name = "synthetic-first-offer-without-transfer-history"
            screenshot.lifetime = .keepAlways
            add(screenshot)

            reject.tap()
            XCTAssertTrue(waitForLabel("accept=0 reject=1", on: decisions))
            XCTAssertTrue(waitForAbsence(incoming))
            XCTAssertFalse(accept.exists)
            XCTAssertFalse(reject.exists)
            XCTAssertFalse(transfers.exists)

            reveal(inject, in: app, towardBottom: false)
            inject.tap()
            XCTAssertTrue(incoming.waitForExistence(timeout: 5))
            XCTAssertEqual(decisions.label, "accept=0 reject=1")
            reveal(empty, in: app, towardBottom: false)
            empty.tap()
            XCTAssertTrue(waitForAbsence(incoming))
            XCTAssertFalse(accept.exists)
            XCTAssertFalse(reject.exists)
            XCTAssertFalse(transfers.exists)
            XCTAssertEqual(decisions.label, "accept=0 reject=1", "Snapshot removal is not a user consent decision")
        }
    }

    @MainActor
    private func checkRenderedPort(locale: String) throws {
        try withRunningSample(locale: locale) { app in
            let prefix = "localTcpPort: "
            let portRow = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", prefix)).firstMatch
            XCTAssertTrue(portRow.waitForExistence(timeout: 5))
            let rendered = portRow.label
            XCTAssertTrue(rendered.hasPrefix(prefix))
            let token = String(rendered.dropFirst(prefix.count))
            XCTAssertFalse(token.isEmpty)
            XCTAssertTrue(token.unicodeScalars.allSatisfy { (0x30...0x39).contains($0.value) })
            let port = try XCTUnwrap(Int32(token), "The rendered token must parse without stripping separators")
            XCTAssertTrue((1_000...65_535).contains(port), "Use a grouping-sensitive real listener port")
            XCTAssertEqual(token, String(port), "Technical endpoint tokens use canonical ASCII decimal")
            let screenshot = XCTAttachment(screenshot: app.screenshot())
            screenshot.name = "synthetic-simulator-port-\(locale)"
            screenshot.lifetime = .keepAlways
            add(screenshot)

            let host = app.textFields["Host (e.g. 192.168.1.42)"]
            reveal(host, in: app, towardBottom: true)
            host.tap()
            dismissKeyboardIntroductionIfPresent(in: app)
            enterText("127.0.0.1", into: host, in: app)
            XCTAssertEqual(host.value as? String, "127.0.0.1")
            // The host keyboard can cover the adjacent Port field. End this
            // edit before revealing and tapping the next production control.
            dismissKeyboard(in: app)
            let inputPort = app.textFields["Port"]
            reveal(inputPort, in: app, towardBottom: true)
            inputPort.tap()
            dismissKeyboardIntroductionIfPresent(in: app)
            enterText(token, into: inputPort, in: app)
            XCTAssertEqual(inputPort.value as? String, token, "Do not repair the displayed token before input")
            dismissKeyboard(in: app)
            let pairing = app.textFields["Peer pairing QR text (p2pkit:v2:…)"]
            reveal(pairing, in: app, towardBottom: true)
            pairing.tap()
            dismissKeyboardIntroductionIfPresent(in: app)
            enterText("invalid-pairing-for-port-parser-probe", into: pairing, in: app)
            dismissKeyboard(in: app)
            let dial = app.buttons["Dial manual peer"]
            reveal(dial, in: app, towardBottom: true)
            XCTAssertTrue(dial.isEnabled)
            dial.tap()
            // This later guard proves the actual production port parser/range accepted
            // the unmodified rendered token. No manual peer connection is attempted.
            XCTAssertTrue(app.staticTexts["Enter the peer's full pairing QR text for this AppId."]
                .waitForExistence(timeout: 5))
        }
    }

    @MainActor
    private func withRunningSample(
        locale: String = "en_US",
        arguments: [String] = [],
        check: (XCUIApplication) throws -> Void
    ) rethrows {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", locale] + arguments
        let monitor = addUIInterruptionMonitor(withDescription: "Local Network permission") { alert in
            for label in ["Allow", "OK"] where alert.buttons[label].exists {
                alert.buttons[label].tap()
                return true
            }
            return false
        }
        defer {
            app.terminate()
            removeUIInterruptionMonitor(monitor)
        }
        app.launch()
        XCTAssertTrue(app.staticTexts["sample-title"].waitForExistence(timeout: 10))
        let status = app.staticTexts["sample-status"]
        XCTAssertEqual(status.label, "Status: Not started")
        let start = app.buttons["start-kit"]
        XCTAssertTrue(start.isHittable)
        // One real coordinate input, not state injection or an operation retry.
        start.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
        app.tap() // Deliver any Local Network interruption to the monitor.
        XCTAssertTrue(waitForLabel("Status: Running", on: status, timeout: 30))
        XCTAssertTrue(app.buttons["stop-kit"].exists)
        try check(app)
        let stop = app.buttons["stop-kit"]
        reveal(stop, in: app, towardBottom: false)
        stop.tap()
        XCTAssertTrue(waitForLabel("Status: Stopped", on: status, timeout: 30))
        XCTAssertTrue(start.exists)
    }

    @MainActor
    private func waitForLabel(_ label: String, on element: XCUIElement, timeout: TimeInterval = 5) -> Bool {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate(format: "label == %@", label), object: element)
        return XCTWaiter.wait(for: [expectation], timeout: timeout) == .completed
    }

    @MainActor
    private func waitForAbsence(_ element: XCUIElement) -> Bool {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: element)
        return XCTWaiter.wait(for: [expectation], timeout: 5) == .completed
    }

    @MainActor
    private func reveal(_ element: XCUIElement, in app: XCUIApplication, towardBottom: Bool) {
        var swiped = false
        for _ in 0..<6 {
            if element.isHittable {
                if swiped {
                    waitForStableFrame(of: element)
                }
                return
            }
            swiped = true
            if towardBottom {
                app.scrollViews.firstMatch.swipeUp()
            } else {
                app.scrollViews.firstMatch.swipeDown()
            }
        }
        if swiped {
            waitForStableFrame(of: element)
        }
        XCTAssertTrue(element.isHittable, "The actual production control must be reachable")
    }

    @MainActor
    private func waitForStableFrame(of element: XCUIElement, timeout: TimeInterval = 1.0) {
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        var previous = element.frame
        while ProcessInfo.processInfo.systemUptime < deadline {
            RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.05))
            let current = element.frame
            if !current.isNull && !current.isInfinite &&
                abs(current.origin.x - previous.origin.x) < 0.5 &&
                abs(current.origin.y - previous.origin.y) < 0.5 &&
                abs(current.size.width - previous.size.width) < 0.5 &&
                abs(current.size.height - previous.size.height) < 0.5 {
                return
            }
            previous = current
        }
    }

    @MainActor
    private func keyboardReadiness(in app: XCUIApplication) -> KeyboardReadiness {
        KeyboardReadiness.observe(
            app.keyboards.keys.allElementsBoundByIndex,
            exists: { $0.exists }, frame: { $0.frame }, isHittable: { $0.isHittable }
        )
    }

    @MainActor
    private func enterText(_ text: String, into field: XCUIElement, in app: XCUIApplication) {
        guard let firstCharacter = text.first else {
            XCTFail("Keyboard input requires nonempty original text")
            return
        }
        let firstKeyIdentifier = String(firstCharacter)
        // XCUITest's bulk event delivered only "127." from "127.0.0.1" on
        // a fresh hosted keyboard. Send each original character exactly once;
        // no paste, value injection, deletion, retry, or repaired port token.
        // Each typeText call synchronizes with the app before the next input.
        var lastObservation: KeyboardInputObservation?
        var lastElapsed: Double?
        var evaluations = 0
        let ready = XCTNSPredicateExpectation(
            predicate: NSPredicate { _, _ in
                evaluations += 1
                let started = ProcessInfo.processInfo.systemUptime
                // Positive input readiness needs the first original character's
                // key, not an inventory of every key. Resolve that named query
                // afresh for each probe; retain geometry and actual hit tests.
                // One candidate is not a native-query latency/atomicity guarantee.
                let key = app.keyboards.keys.matching(identifier: firstKeyIdentifier).firstMatch
                lastObservation = KeyboardReadiness.observeInput(
                    [key],
                    exists: { $0.exists }, frame: { $0.frame }, isHittable: { $0.isHittable }
                )
                lastElapsed = ProcessInfo.processInfo.systemUptime - started
                return lastObservation?.state == .hittable
            },
            object: nil
        )
        let readinessResult = XCTWaiter.wait(for: [ready], timeout: 5)
        if readinessResult != .completed {
            // Preserve the original cached failure before a separate diagnostic
            // snapshot. Neither observation changes readiness or repeats input.
            let elapsed = lastElapsed.flatMap { $0.isFinite && $0 >= 0 ? String($0) : nil } ?? "UNAVAILABLE"
            print("KEYBOARD_INPUT_READINESS_FAILURE waiter=\(readinessResult.rawValue) " +
                "evaluations=\(evaluations) lastElapsedSeconds=\(elapsed) " +
                (lastObservation?.diagnostic ?? "state=NOT_OBSERVED"))
            recordKeyboardInputFailureSnapshot(in: app)
        }
        XCTAssertEqual(readinessResult, .completed)
        for character in text {
            field.typeText(String(character))
        }
        let entered = XCTNSPredicateExpectation(
            predicate: NSPredicate(format: "value == %@", text), object: field
        )
        XCTAssertEqual(
            XCTWaiter.wait(for: [entered], timeout: 5), .completed,
            "Every original character must reach the actual production field"
        )
    }

    @MainActor
    private func dismissKeyboard(in app: XCUIApplication) {
        dismissKeyboardIntroductionIfPresent(in: app)
        // A dismissed iOS keyboard can retain an accessibility Keyboard node.
        // The hosted failure recording showed the keyboard disappear while an
        // `exists == false` assertion still failed. Require real hittable keys
        // before the single Done input, then no hittable or indeterminate keys
        // in ANY keyboard. Invalid geometry cannot prove dismissal; an
        // always-nonhittable container or a stale firstMatch cannot pass.
        XCTAssertTrue(
            keyboardReadiness(in: app) == .hittable,
            "A software keyboard key must actually be reachable before Done"
        )
        let done = app.buttons["sample-keyboard-done"]
        XCTAssertTrue(done.exists, "The production keyboard toolbar must provide Done")
        XCTAssertTrue(done.isHittable, "The keyboard toolbar must not be covered by system setup UI")
        // Target the actual app toolbar, not a system button with the same label.
        // A coordinate event exercises its visible hit target just like Start.
        done.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).tap()
        let dismissed = XCTNSPredicateExpectation(
            predicate: NSPredicate { _, _ in
                self.keyboardReadiness(in: app) == .notHittable
            },
            object: nil
        )
        XCTAssertEqual(
            XCTWaiter.wait(for: [dismissed], timeout: 5),
            .completed,
            "Done must actually dismiss the interactive software keyboard"
        )
    }

    @MainActor
    private func dismissKeyboardIntroductionIfPresent(in app: XCUIApplication) {
        // Fresh simulators can display this system-owned first-use sheet above
        // the app's keyboard toolbar. Do not swipe through it, change keyboard
        // preferences, or dismiss arbitrary Continue buttons/permission prompts.
        let introduction = app.staticTexts["Type English and German"]
        let introductionPresent = introduction.exists
        // This cached one-shot result adds no AX query. It describes only this
        // check, not the introduction's state throughout a later readiness wait.
        print("KEYBOARD_INTRODUCTION_OBSERVATION phase=PRE_ACTION " +
            "present=\(introductionPresent) atomicWithReadiness=false diagnosticOnly=true")
        guard introductionPresent else { return }
        XCTAssertFalse(dismissedKeyboardIntroduction, "An acknowledged system introduction must not be retried")
        XCTAssertTrue(app.staticTexts["Type both languages on the same keyboard. Customize in Settings."].exists)
        let proceed = app.buttons["Continue"]
        XCTAssertTrue(proceed.isHittable, "The identified keyboard introduction must be reachable")
        XCTContext.runActivity(named: "Dismiss the known first-use bilingual keyboard introduction") { _ in
            proceed.tap()
            XCTAssertTrue(waitForAbsence(introduction), "The system sheet must be gone before using app controls")
        }
        dismissedKeyboardIntroduction = true
    }

    @MainActor
    private func recordKeyboardInputFailureSnapshot(in app: XCUIApplication) {
        // Diagnostic only for #520: this later AX state cannot explain the
        // earlier missing key by itself or turn the failed wait into readiness.
        // Bound emitted UTF-8, not the duration of the native snapshot query.
        // Existing command stdout is retained as encrypted private CI evidence.
        print("KEYBOARD_INPUT_READINESS_AX_BEGIN phase=POST_WAIT diagnosticOnly=true")
        let started = ProcessInfo.processInfo.systemUptime
        let snapshot = app.debugDescription
        let elapsed = ProcessInfo.processInfo.systemUptime - started
        let maximumBytes = 128 * 1024
        let snapshotBytes = Array(snapshot.utf8.prefix(maximumBytes + 1))
        let truncated = snapshotBytes.count > maximumBytes
        var prefixLength = min(snapshotBytes.count, maximumBytes)
        if truncated {
            // One lookahead byte lets the prefix end on a complete UTF-8 scalar.
            while prefixLength > 0 && (snapshotBytes[prefixLength] & 0xC0) == 0x80 {
                prefixLength -= 1
            }
        }
        let duration = elapsed.isFinite && elapsed >= 0 ? String(elapsed) : "UNAVAILABLE"
        print("KEYBOARD_INPUT_READINESS_AX_BODY bytes=\(prefixLength) truncated=\(truncated) " +
            "queryElapsedSeconds=\(duration)")
        print(String(decoding: snapshotBytes.prefix(prefixLength), as: UTF8.self))
        print("KEYBOARD_INPUT_READINESS_AX_END diagnosticOnly=true")
    }
}
