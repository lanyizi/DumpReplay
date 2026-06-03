; filler.asm — Large INT3 placeholder in .text$A section.
; The linker merges this into .text.  The filler is large enough (32 MB)
; that regardless of exact placement, the VA range [0x400000, 0x500000)
; is guaranteed to be inside it.  Exported symbols allow runtime verification.
    .386
    .model flat

_TEXT$A SEGMENT DWORD PUBLIC 'CODE'
    PUBLIC _FillerStart
_FillerStart:
    db 33554432 DUP (0CCh)   ; 32 MB of INT3
    PUBLIC _FillerEnd
_FillerEnd:
_TEXT$A ENDS

    END
